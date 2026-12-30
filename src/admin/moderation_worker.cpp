#include "dc24h/admin/moderation_worker.hpp"
#include "dc24h/accounts/repository.hpp"
#include "dc24h/audit/repository.hpp"
#include "dc24h/bans/repository.hpp"
#include "dc24h/security/moderation.hpp"
#include <iomanip>
#include <sstream>

namespace dc24h::admin {

namespace {
std::string utc(bans::Timestamp seconds) {
    using namespace std::chrono;
    const sys_seconds point{std::chrono::seconds(seconds)};
    const auto midnight = floor<days>(point);
    const year_month_day date{midnight};
    const hh_mm_ss clock(point - midnight);
    std::ostringstream result;
    result << std::setfill('0') << std::setw(4) << int(date.year()) << '-'
        << std::setw(2) << unsigned(date.month()) << '-' << std::setw(2) << unsigned(date.day()) << ' '
        << std::setw(2) << clock.hours().count() << ':' << std::setw(2) << clock.minutes().count() << ':'
        << std::setw(2) << clock.seconds().count() << " UTC";
    return result.str();
}

void read_operation(database::Connection& connection, LiveJob& job, security::RolePolicy roles, bans::Timestamp now) {
    const bool kick = job.action == LiveAction::kick_status;
    const auto permission = kick ? security::Permission::revoke_sessions : security::Permission::ban_users;
    if (!security::allows(job.actor_role, permission, roles)) { return; }
    if (kick) {
        const auto row = audit::Repository(connection).kick(job.target);
        if (!row || row->actor != job.actor_account) { return; }
        const auto result = row->outcome == "succeeded" ? "closing started" : row->outcome == "started" ?
            "execution unconfirmed" : "refused";
        job.reply = "Kick " + std::to_string(row->id) + " | " + result + " | " + utc(row->occurred_at);
    } else {
        const auto saved = bans::Repository(connection).find_with_policy(job.target);
        if (!saved || saved->ban.created_by != job.actor_account) { return; }
        const auto& record = saved->ban;
        job.policy_revision = saved->revision;
        job.record_revision = record.revision;
        job.reply = "Ban " + std::to_string(record.id) + " | SQL " + std::string(bans::state_key(bans::state_at(record, now))) +
            " | " + utc(record.revoked_at.value_or(record.created_at));
    }
    job.succeeded = true;
}

void read_ban_list_page(dc24h::database::Connection& connection, dc24h::admin::LiveJob& job, dc24h::bans::Timestamp now) {
    using namespace dc24h;
    const auto rows = bans::Repository(connection).list(job.ban_cursor, bans::Filter::all, now);
    std::string reply = job.ban_cursor == 0 ? "Ban list (all states)" : "Ban list (continued)";
    for (const auto& ban : rows) {
        reply.append("\n#").append(std::to_string(ban.id)).append(" ").append(bans::kind_key(ban.kind))
            .append(":").append(ban.subject).append(" (").append(bans::state_key(bans::state_at(ban, now)));
        if (const auto remaining = bans::seconds_left(ban, now); remaining && *remaining > 0) {
            reply.append(", ").append(std::to_string(*remaining)).append(" s left");
        }
        reply.append(") ").append(ban.reason);
    }
    if (rows.size() == bans::Repository::page_size) {
        job.ban_cursor = rows.back().id;
    } else {
        if (rows.empty() && job.ban_cursor == 0) { reply = "Ban list is empty."; }
        else { reply += "\nEnd of ban list."; }
        job.ban_cursor = 0;
    }
    job.reply = std::move(reply);
}
} // namespace

std::jthread start_moderation(database::Options options, std::shared_ptr<LiveModeration> moderation,
    security::RolePolicy moderation_roles, std::function<void(std::string_view)> warning) {
    return std::jthread([options = std::move(options), moderation = std::move(moderation),
        moderation_roles = std::move(moderation_roles), warning = std::move(warning)](std::stop_token stop){
        using namespace dc24h;
        using admin::LiveState;using admin::LiveAction;
        auto durable = options;
        durable.shutdown = {};
        for(;;){
            bool work=false;
            for(const auto& job:moderation->snapshot()){
                if(!job){continue;}
                const auto state=job->state.load();
                const bool abandoned_kick = state == LiveState::prepared && stop.stop_requested();
                const bool finish_kick = state == LiveState::finish || abandoned_kick;
                if(!finish_kick&&(state!=LiveState::queued||stop.stop_requested()||options.shutdown.stop_requested())){continue;}
                job->state.store(LiveState::working);
                work=true;
                try{
                    // Settle durable kick intents even after new work has been cancelled.
                    database::Connection connection(finish_kick ? durable : options);
                    audit::Repository audit(connection);
                    if(finish_kick){
                        job->succeeded = !abandoned_kick && job->succeeded;
                        audit.finish_kick(job->record_id,job->actor_account,
                            abandoned_kick ? "stale" : kick_result_key(job->kick_result), bans::Directory::now());
                        job->state.store(LiveState::complete);
                        continue;
                    }
                    const auto id=accounts::AccountId::from_value(job->actor_account);
                    const auto actor=id?accounts::AccountRepository(connection).find_by_id(*id):std::nullopt;
                    if(!actor||actor->account.status()!=accounts::Status::active||actor->account.role()!=job->actor_role||
                        connection.scalar("SELECT COUNT(*) FROM dc24h_account_adc_credentials WHERE account_id=?",
                            {std::to_string(job->actor_account)})!="1"){
                        job->succeeded=false;job->state.store(LiveState::complete);continue;
                    }
                    const auto now=bans::Directory::now();
                    if (job->action == LiveAction::banlist) {
                        job->succeeded = security::allows(job->actor_role, security::Permission::ban_users, moderation_roles);
                        if (job->succeeded) { read_ban_list_page(connection, *job, now); }
                        job->state.store(LiveState::complete);
                        continue;
                    }
                    if (job->action == LiveAction::kick_status || job->action == LiveAction::ban_status) {
                        read_operation(connection, *job, moderation_roles, now);
                        job->state.store(LiveState::complete);
                        continue;
                    }
                    if(job->action==LiveAction::kick){
                        if(!security::actor_may(security::ModerationOperation::kick,job->actor_role,moderation_roles)){
                            job->succeeded=false;job->state.store(LiveState::complete);continue;
                        }
                        const auto duty = bans::Repository(connection).duty(job->actor_account);
                        if (duty && !duty->allows("adc",{}, {},now)) {
                            job->succeeded=false;job->state.store(LiveState::complete);continue;
                        }
                        const audit::KickDetails details{"adc", moderation->instance(), {}, job->category, job->reason, {},
                            job->subject.empty() ? "" : std::string(bans::kind_key(job->kind)), job->subject,
                            job->category == "hub_rules" ? "1" : "", {}};
                        job->record_id=audit.begin_kick(job->actor_account,job->target,now,details).first.id;
                        job->state.store(LiveState::prepared);
                        continue;
                    }
                    bans::Service service(connection);
                    if(job->action==LiveAction::ban){
                        const auto expiry=job->duration?std::optional<bans::Timestamp>{bans::expires_after(now,job->duration)}:std::nullopt;
                        job->record_id=service.create_authenticated(*actor,job->kind,job->subject,job->reason,expiry,now).id;
                    }else{
                        const auto record=bans::Repository(connection).find(job->target);
                        if(!record){job->succeeded=false;job->state.store(LiveState::complete);continue;}
                        job->record_id=service.revoke_authenticated(*actor,*record,now).id;
                    }
                    job->succeeded=true;job->state.store(LiveState::complete);
                } catch (const bans::Error& error) {
                    switch (error.kind()) {
                    case bans::ErrorKind::approval_required:
                        job->refusal = "Ban requires a second approval";
                        break;
                    case bans::ErrorKind::capacity:
                        job->refusal = "Active ban catalog is full";
                        break;
                    case bans::ErrorKind::forbidden:
                    case bans::ErrorKind::invalid_input:
                    case bans::ErrorKind::stale:
                    case bans::ErrorKind::not_found:
                        break;
                    default:
                        warning("Moderation storage unavailable");
                        job->state.store(LiveState::failed);
                        continue;
                    }
                    job->succeeded = false;
                    job->state.store(LiveState::complete);
                }catch(...){
                    warning("Moderation result not confirmed; inspect audit");
                    job->state.store(LiveState::failed);
                }
            }
            // Take a fresh snapshot after a stop so a just-prepared
            // intent is settled after the reactor has returned.
            if(stop.stop_requested() && !work){break;}
            if(!work){std::this_thread::sleep_for(std::chrono::milliseconds(50));}
        }
    });
}

} // namespace dc24h::admin
