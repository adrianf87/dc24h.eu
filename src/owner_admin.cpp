#include "dc24h/admin/core.hpp"
#include "dc24h/accounts/adc_authentication.hpp"
#include "dc24h/accounts/identity_mapping.hpp"
#include "dc24h/accounts/management.hpp"
#include "dc24h/accounts/repository.hpp"
#include "dc24h/configuration/configuration.hpp"
#include "dc24h/database/database.hpp"
#include "dc24h/security/secret_file.hpp"
#include "dc24h/version.hpp"
#ifdef _WIN32
#include "dc24h/platform/inet.hpp"
#include "dc24h/platform/windows.hpp"
#endif
#include <openssl/crypto.h>
#include <charconv>
#include <chrono>
#include <iostream>
#include <limits>
#include <map>
#include <vector>

namespace {
struct Secret {
    std::string text;
    ~Secret() { OPENSSL_cleanse(text.data(),text.size()); }
};
std::uint64_t number(const std::string& text) {
    std::uint64_t value{};
    const auto [end,error] = std::from_chars(text.data(),text.data()+text.size(),value);
    if (error != std::errc{} || end != text.data()+text.size() || !value ||
        value > std::uint64_t(std::numeric_limits<std::int64_t>::max()) || std::to_string(value) != text) {
        throw std::runtime_error("Invalid input");
    }
    return value;
}
void metadata(std::string_view prefix, const dc24h::accounts::StoredAccount& account) {
    std::cout << prefix << "_id=" << account.account.id().value() << ' ' << prefix << "_revision=" << account.revision << '\n';
}

int owner_command(int argc, char* argv[]) {
    using namespace dc24h;
    auto language = i18n::Language::us;
    bool adc_enrollment = false;
    try {
        if (argc == 2 && std::string_view(argv[1]) == "--version") { std::cout << "dc24h-owner " << version << '\n'; return 0; }
        if (argc == 2 && std::string_view(argv[1]) == "--help") {
            std::cout << "Bootstrap and transfer require stopped hub and maintenance processes.\n"
                "dc24h-owner --config maintenance.ini --bootstrap NAME --password-file FILE --confirm-stopped\n"
                "dc24h-owner --config maintenance.ini --stage4-bootstrap NAME --password-file FILE [--email-file FILE] --confirm-stopped\n"
                "dc24h-owner --config maintenance.ini --hub-enroll-owner NAME --nickname NICK --cid CID --adc-key-file FILE --password-file FILE --adc-password-file FILE [--share-webadmin-owner]\n"
                "dc24h-owner --config maintenance.ini --hub-enroll-owner NAME --session-cid --share-webadmin-owner --adc-key-file FILE --password-file FILE --adc-password-file FILE\n"
                "dc24h-owner --config maintenance.ini --hub-enroll-account NAME --adc-key-file FILE --password-file FILE --adc-password-file FILE\n"
                "dc24h-owner --config maintenance.ini --hub-enroll-pinger NAME --adc-key-file FILE --password-file FILE --adc-password-file FILE\n"
                "dc24h-owner --config maintenance.ini --transfer OWNER_ID --revision REV --to ADMIN_ID --to-revision REV --password-file FILE --target-password-file FILE --confirm-stopped\n";
#ifdef _WIN32
            std::cout << "Provide passwords through private NTFS files restricted to trusted local accounts.\n";
#else
            std::cout << "Passwords must be in private same-UID regular files (0600/0400), never command arguments.\n";
#endif
            return 0;
        }
        std::map<std::string,std::string> options; bool confirmed = false, shared_owner = false, session_cid = false;
        for (int i = 1; i < argc; ++i) {
            const std::string key = argv[i];
            if (key == "--confirm-stopped") { if (confirmed) { throw std::runtime_error("Duplicate option"); } confirmed = true; continue; }
            if (key == "--session-cid") {
                if (session_cid) { throw std::runtime_error("Duplicate option"); }
                session_cid = true;
                continue;
            }
            if (key == "--share-webadmin-owner") {
                if (shared_owner) { throw std::runtime_error("Duplicate option"); }
                shared_owner = true;
                continue;
            }
            if (key != "--config" && key != "--bootstrap" && key != "--stage4-bootstrap" && key != "--password-file" && key != "--email-file" && key != "--transfer" &&
                key != "--revision" && key != "--to" && key != "--to-revision" && key != "--target-password-file" &&
                key != "--hub-enroll-owner" && key != "--nickname" && key != "--cid" && key != "--adc-key-file" &&
                key != "--hub-enroll-pinger" && key != "--hub-enroll-account" && key != "--adc-password-file") {
                throw std::runtime_error("Unknown option");
            }
            if (++i == argc || !options.emplace(key,argv[i]).second) { throw std::runtime_error("Invalid option"); }
        }
        const bool enroll = options.contains("--hub-enroll-owner");
        const bool pinger = options.contains("--hub-enroll-pinger");
        const bool regular = options.contains("--hub-enroll-account");
        adc_enrollment = enroll || pinger || regular;
        if ((regular || pinger) && (options.size() != 5 || (regular && pinger) || enroll || shared_owner || session_cid ||
            !options.contains("--config") || !options.contains("--adc-key-file") ||
            !options.contains("--password-file") || !options.contains("--adc-password-file"))) {
            throw std::runtime_error("Invalid ADC enrollment options");
        }
        if (!adc_enrollment && (shared_owner || session_cid || options.contains("--nickname") ||
            options.contains("--cid") || options.contains("--adc-key-file") || options.contains("--adc-password-file"))) {
            throw std::runtime_error("Invalid options");
        }
        if (enroll && (options.size() != (session_cid ? 5U : 7U) ||
                       (session_cid ? (!shared_owner || options.contains("--nickname") || options.contains("--cid"))
                                    : (!options.contains("--nickname") || !options.contains("--cid"))) ||
                       !options.contains("--adc-key-file") || !options.contains("--password-file") ||
                       !options.contains("--adc-password-file") || !options.contains("--config"))) {
            throw std::runtime_error("Invalid options");
        }
        const bool stage4 = options.contains("--stage4-bootstrap");
        const bool bootstrap = stage4 || options.contains("--bootstrap");
        const bool email_file = options.contains("--email-file");
        if (!adc_enrollment && (!confirmed || (email_file && !stage4) || options.size() != (bootstrap ? 3U : 7U) + email_file)) {
            throw std::runtime_error("Invalid options");
        }
#ifdef _WIN32
        const auto settings = configuration::load_file(options.at("--config"));
        configuration::validate(settings);
#else
        char* config_argv[]{argv[0],const_cast<char*>("--config"),options.at("--config").data()};
        const auto settings = configuration::parse_arguments(3,config_argv).settings;
#endif
        language = settings.logging.language;
        if (!settings.database.enabled || settings.authentication.enabled) { throw std::runtime_error("Invalid maintenance configuration"); }
        if (regular || pinger) {
            const auto name = accounts::AccountName::create(options.at(pinger ? "--hub-enroll-pinger" : "--hub-enroll-account"));
            if (!name) { throw std::runtime_error("Invalid input"); }
            const Secret proof{security::read_private_secret(options.at("--password-file"))};
            const Secret password{security::read_private_secret(options.at("--adc-password-file"))};
            const auto key = accounts::AdcSecretKey::load(options.at("--adc-key-file"));
            database::Connection connection(settings.database);
            const auto account = accounts::AccountRepository(connection).find_by_name(*name);
            if (!account) { throw std::runtime_error("Invalid input"); }
            const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
            accounts::AdcCredentialService credentials(connection, *key);
            const auto enrolled = pinger ?
                credentials.enroll_pinger(account->account.id(), proof.text, password.text, now) :
                credentials.enroll_account(account->account.id(), proof.text, password.text, now);
            if (pinger) { std::cout << i18n::translate("Pinger provisioning completed", language) << '\n'; }
            metadata(pinger ? "pinger" : "account", enrolled);
            return 0;
        }
        if (enroll) {
            // Enrollment proves the existing Owner password. Legacy mode also binds a nickname and CID.
            const auto name = accounts::AccountName::create(options.at("--hub-enroll-owner"));
            const auto identity = session_cid ? std::nullopt :
                accounts::IdentityKey::create(options.at("--nickname"),options.at("--cid"));
            if (!name || (!session_cid && !identity)) { throw std::runtime_error("Invalid input"); }
            const Secret proof{security::read_private_secret(options.at("--password-file"))};
            const Secret password{security::read_private_secret(options.at("--adc-password-file"))};
            const auto key = accounts::AdcSecretKey::load(options.at("--adc-key-file"));
            database::Connection connection(settings.database);
            auto stored = accounts::AccountRepository(connection).find_by_name(*name);
            if (!stored || stored->account.role() != accounts::Role::owner) { throw std::runtime_error("Invalid input"); }
            const bool web_owner = connection.scalar(
                    "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() "
                    "AND table_name='dc24h_emails'") == "1" &&
                connection.scalar("SELECT COUNT(*) FROM dc24h_emails WHERE account_id=? AND initial_owner=1",
                    {std::to_string(stored->account.id().value())}) != "0";
            if (web_owner != shared_owner) { throw std::runtime_error("Invalid input"); }
            const auto enrolled_at = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
            const auto enrolled = accounts::AdcCredentialService(connection, *key).enroll_owner(stored->account.id(),
                proof.text, password.text, enrolled_at, shared_owner, identity ? &*identity : nullptr);
            std::cout << i18n::translate("Owner provisioning completed",language) << '\n'; metadata("owner",enrolled);
            return 0;
        }
        // Validate all IDs/flags and read both protected files before connecting.
        const auto owner_id = bootstrap ? 0 : number(options.at("--transfer"));
        const auto owner_revision = bootstrap ? 0 : number(options.at("--revision"));
        const auto target_id = bootstrap ? 0 : number(options.at("--to"));
        const auto target_revision = bootstrap ? 0 : number(options.at("--to-revision"));
        Secret proof{security::read_private_secret(options.at("--password-file"))};
        Secret target{bootstrap ? std::string{} : security::read_private_secret(options.at("--target-password-file"))};
        admin::Engine engine(settings.database,admin::Origin::owner_cli);
        const auto now = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
        admin::Command command;command.time=now;
        if (stage4) {
            const Secret email{email_file ? security::read_private_secret(options.at("--email-file")) : "admin@dc24h.eu"};
            database::Connection connection(settings.database);
            const auto result = accounts::AccountManagementService(connection).bootstrap_owner(
                options.at("--stage4-bootstrap"), proof.text, now, std::string_view(email.text));
            metadata("owner",result);
        } else if (bootstrap) {
            command.action=admin::Action::bootstrap_owner;command.name=options.at("--bootstrap");command.password=proof.text;
            const auto result = std::get<accounts::StoredAccount>(engine.execute(command));
            std::cout << i18n::translate("Owner provisioning completed",language) << '\n'; metadata("owner",result);
        } else {
            command.action=admin::Action::transfer_owner;command.actor={owner_id,owner_revision};command.target={target_id,target_revision};
            command.proof=proof.text;command.successor_proof=target.text;
            const auto result = std::get<accounts::OwnershipTransfer>(engine.execute(command));
            std::cout << i18n::translate("Ownership transfer completed",language) << '\n';
            metadata("former_owner",result.former_owner); metadata("owner",result.new_owner);
        }
        return 0;
    } catch (const database::Error& error) {
        if (error.outcome_unknown()) {
            std::cerr << i18n::translate(adc_enrollment ? "ADC enrollment outcome unknown. Inspect storage before retrying."
                : "Ownership outcome unknown; inspect storage before retrying", language) << '\n';
            return 3;
        }
    } catch (const admin::Error& error) {
        if (error.kind()==admin::ErrorKind::outcome_unknown) { std::cerr << i18n::translate("Ownership outcome unknown; inspect storage before retrying",language) << '\n'; return 3; }
    } catch (...) {}
    std::cerr << i18n::translate(adc_enrollment ? "ADC enrollment refused" : "Ownership operation refused", language) << '\n';
    return 1;
}
} // namespace

#ifdef _WIN32
int wmain(int argc, wchar_t** argv) {
    WSADATA data{};
    if (WSAStartup(MAKEWORD(2, 2), &data)) {
        std::cerr << "Winsock initialization failed\n";
        return 1;
    }
    struct Winsock { ~Winsock() { WSACleanup(); } } winsock;
    try {
        std::vector<std::string> arguments;
        arguments.reserve(static_cast<std::size_t>(argc));
        for (int i = 0; i < argc; ++i) {
            arguments.emplace_back(*argv[i] ? dc24h::windows::utf8(argv[i]) : std::string{});
        }
        std::vector<char*> pointers;
        pointers.reserve(arguments.size());
        for (auto& argument : arguments) { pointers.push_back(argument.data()); }
        return owner_command(argc, pointers.data());
    } catch (const std::exception&) {
        std::cerr << "Invalid command argument\n";
        return 1;
    }
}
#else
int main(int argc, char** argv) {
    return owner_command(argc, argv);
}
#endif
