#include "dc24h/admin/moderation_worker.hpp"
#include "dc24h/accounts/repository.hpp"
#include "dc24h/audit/repository.hpp"
#include "dc24h/bans/repository.hpp"
#include "dc24h/security/moderation.hpp"

namespace dc24h::admin {

namespace {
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
                        audit.finish_kick(job->record_id,job->actor_account,job->succeeded);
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
                    if(job->action==LiveAction::kick){
                        if(!security::actor_may(security::ModerationOperation::kick,job->actor_role,moderation_roles)){
                            job->succeeded=false;job->state.store(LiveState::complete);continue;
                        }
                        job->record_id=audit.begin_kick(job->actor_account,job->target,now);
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
                }catch(const bans::Error& error){
                    if(error.kind()==bans::ErrorKind::forbidden||error.kind()==bans::ErrorKind::invalid_input||
                        error.kind()==bans::ErrorKind::stale||error.kind()==bans::ErrorKind::not_found){
                        job->succeeded=false;job->state.store(LiveState::complete);
                    }else{warning("Moderation storage unavailable");job->state.store(LiveState::failed);}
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
