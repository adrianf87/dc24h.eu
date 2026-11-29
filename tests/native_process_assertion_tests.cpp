// Native C++20 pass/fail checks for real isolated hub, MariaDB, Apache and TLS
// process fixtures.  Python drives processes and gathers observations, while
// this executable owns all assertion evaluations and registered test names.
#include <cerrno>
#include <cmath>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>
#include <algorithm>
#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {
namespace fs = std::filesystem;

struct Decl {
    std::string_view suite, name;
};
// Every prior unittest method and each hosted one-shot exercise is retained.
constexpr Decl cases[] = {
    {"account_webadmin_process_tests", "exercise"},
    {"adc_ctm_process_tests", "test_ctm_routing_recovery_and_privacy"},
    {"adc_login_process_tests", "test_adcs_idle_deadline_tracks_inbound_keepalive_chat_and_search"},
    {"adc_login_process_tests", "test_idle_off_preserves_adcs_handshake_login_partial_frame_and_capacity"},
    {"adc_login_process_tests", "test_mixed_transport_login_presence_updates_and_reconnect"},
    {"adc_login_process_tests", "test_dcpp_shaped_guest_wire_does_not_grant_operator_rights"},
    {"adc_login_process_tests", "test_failures_do_not_announce_or_steal_identity"},
    {"adc_login_process_tests", "test_beta07_negotiation_refuses_duplicate_sup_and_preauth_frames"},
    {"adc_login_process_tests", "test_absolute_login_deadline_ignores_keepalives"},
    {"adc_login_process_tests", "test_slow_reader_cannot_starve_other_login_or_shutdown"},
    {"adc_login_process_tests", "test_beta06_slow_reader_releases_budget_and_healthy_peers_remain_fair"},
    {"adc_msg_process_tests", "test_valid_frames_and_syntax_recovery"},
    {"adc_msg_process_tests", "test_invalid_flags_source_and_readiness"},
    {"adc_process_tests", "test_fragmented_and_coalesced_frames"},
    {"adc_process_tests", "test_invalid_frames_are_ignored_and_stream_recovers"},
    {"adc_process_tests", "test_base_argument_syntax_and_extension_recovery"},
    {"adc_process_tests", "test_independent_client_buffers_and_partial_eof"},
    {"adc_process_tests", "test_oversize_input_resynchronizes_without_affecting_other_clients"},
    {"adc_process_tests", "test_sensitive_parameters_never_enter_logs"},
    {"adc_rcm_process_tests", "test_reverse_routing_and_ctm_response"},
    {"adc_res_process_tests", "test_validation_recovery_and_privacy"},
    {"adc_sch_process_tests", "test_beta08_search_reply_to_peer_connection_survives_bad_active_mode"},
    {"adc_sch_process_tests", "test_fields_limits_ignored_queries_recovery_and_source_priority"},
    {"adc_status_process_tests", "test_rejections_self_quit_and_foreign_quit_forgery"},
    {"adc_status_process_tests", "test_peer_success_recoverable_fatal_and_reconnect"},
    {"adc_status_process_tests", "test_direct_echo_broadcast_feature_statuses_keep_hub_sessions"},
    {"adc_status_process_tests", "test_deadlines_and_quotas_notify_before_closing"},
    {"adcs_process_tests", "test_tls12_or_later_and_adc_parser"},
    {"adcs_process_tests", "test_reference_client_checks_dns_or_ip_san_by_requested_identity"},
    {"adcs_process_tests", "test_base_argument_syntax_recovers_inside_tls"},
    {"adcs_process_tests", "test_mixed_listeners_and_bad_handshakes"},
    {"adcs_process_tests", "test_missing_and_invalid_credentials"},
    {"adcs_process_tests", "test_explicit_tls12_and_tls13"},
    {"adcs_process_tests", "test_tls_only_and_fragmented_frames"},
    {"adcs_process_tests", "test_stalled_handshake_timeout_and_recovery"},
    {"adcs_process_tests", "test_legacy_tls_rejected_and_next_client_survives"},
    {"adcs_process_tests", "test_bad_key_mismatch_encryption_and_missing_file_fail_before_ready"},
    {"adcs_process_tests", "test_resets_during_handshake_do_not_raise_sigpipe"},
    {"adcs_process_tests", "test_concurrent_bad_tls_handshakes_leave_restarted_adcs_healthy"},
    {"adcs_process_tests", "test_simultaneous_large_tls_streams_and_shutdown"},
    {"adcs_reload_tests", "test_context_replacement_and_failed_reloads_keep_existing_sessions"},
    {"anti_flood_process_tests", "test_combined_modes_count_suppression_recovery_and_spoof"},
    {"anti_flood_process_tests", "test_byte_quota_is_independent_and_counts_decoded_text"},
    {"apache_https_proxy_tests", "test_static_redirect_secrets_and_tls_versions"},
    {"apache_https_proxy_tests", "test_allowlisted_requests_reach_only_the_loopback_adapter"},
    {"apache_https_proxy_tests", "test_client_secrets_are_stripped_and_a_valid_grant_is_forwarded"},
    {"apache_https_proxy_tests", "test_disallowed_api_shapes_never_reach_the_adapter"},
    {"apache_https_proxy_tests", "test_trace_chunked_and_forward_proxy_are_rejected"},
    {"apache_https_proxy_tests", "test_legacy_tls_versions_are_rejected"},
    {"apache_https_proxy_tests", "test_mismatched_key_fails_startup"},
    {"apache_https_tests", "test_http_redirect_preserves_path_query_and_ignores_untrusted_host"},
    {"apache_https_tests", "test_verified_tls12_and_tls13_serve_static_assets"},
    {"apache_https_tests", "test_headers_apply_to_success_and_denied_or_missing_resources"},
    {"apache_https_tests", "test_private_routes_hidden_paths_secrets_indexes_and_symlinks_are_denied"},
    {"apache_https_tests", "test_untrusted_certificate_and_wrong_hostname_are_rejected"},
    {"apache_https_tests", "test_legacy_tls_versions_are_rejected"},
    {"apache_https_tests", "test_missing_credentials_fail_configcheck_and_mismatched_key_fails_startup"},
    {"apache_remote_gateway_tests", "test_allowlisted_routes_and_isolation"},
    {"apache_remote_gateway_tests", "test_browser_credentials_stripped"},
    {"apache_remote_gateway_tests", "test_private_paths_never_forward"},
    {"apache_remote_gateway_tests", "test_adversarial_paths_are_never_normalized_into_private_proxy"},
    {"apache_remote_gateway_tests", "test_bounded_https_api_and_portal_concurrency"},
    {"apache_remote_gateway_tests", "test_host_method_query_and_origin_denied_before_proxy"},
    {"apache_remote_gateway_tests", "test_static_portal_only_and_oversized_request_denied"},
    {"apache_remote_gateway_tests", "test_certificate_hostname_and_trust_are_verified_by_client"},
    {"apache_remote_gateway_tests", "test_chunked_post_denied_before_proxy"},
    {"apache_remote_gateway_tests", "test_get_request_bodies_denied_before_proxy"},
    {"apache_remote_gateway_tests", "test_plain_http_never_downgrades_to_the_remote_portal"},
    {"apache_remote_gateway_tests", "test_tls_only"},
    {"apache_remote_gateway_tests", "test_tls_12_and_13_negotiate_authenticated_aead"},
    {"api_process_tests", "test_authentication_routes_and_real_counters"},
    {"api_process_tests", "test_ready_user_directory_hides_identity_secrets"},
    {"api_process_tests", "test_strict_framing_limits_and_recovery"},
    {"api_process_tests", "test_multiple_clients_absolute_timeout_and_slot_recovery"},
    {"api_process_tests", "test_private_files_startup_checks_and_collision_protection"},
    {"api_process_tests", "test_peer_uid_even_if_permissions_are_relaxed_after_start"},
    {"api_process_tests", "test_configuration_and_disabled_defaults"},
    {"bans_process_tests", "exercise"},
    {"beta06_authenticated_api_process_tests", "run"},
    {"beta07_dpkg_process_tests", "run"},
};
static_assert(std::size(cases) == 80);

struct Temp {
    fs::path path;
    Temp() {
        auto pattern = (fs::temp_directory_path() / "dc24h-native-process-XXXXXX").string();
        const auto* result = ::mkdtemp(pattern.data());
        if (!result) throw std::runtime_error("Cannot create isolated assertion trace");
        path = result;
    }
    ~Temp() {
        std::error_code error;
        fs::remove_all(path, error);
    }
};

std::string from_hex(std::string_view input) {
    if (input.size() % 2) throw std::runtime_error("Truncated fixture field");
    std::string output;
    output.reserve(input.size() / 2);
    auto digit = [](char value) -> unsigned {
        if (value >= '0' && value <= '9') return unsigned(value - '0');
        if (value >= 'a' && value <= 'f') return unsigned(value - 'a' + 10);
        throw std::runtime_error("Malformed fixture field");
    };
    for (std::size_t i = 0; i < input.size(); i += 2)
        output.push_back(char((digit(input[i]) << 4) | digit(input[i + 1])));
    return output;
}

std::vector<std::string> parts(std::string_view line) {
    std::vector<std::string> fields;
    while (true) {
        const auto end = line.find('\t');
        fields.emplace_back(line.substr(0, end));
        if (end == std::string_view::npos) break;
        line.remove_prefix(end + 1);
    }
    return fields;
}

bool expected_exception(std::string_view expected, std::string_view actual) {
    while (!expected.empty()) {
        const auto end = expected.find(',');
        auto name = expected.substr(0, end);
        std::string_view remaining = actual;
        while (!remaining.empty()) {
            const auto split = remaining.find(',');
            if (remaining.substr(0, split) == name) return true;
            if (split == std::string_view::npos) break;
            remaining.remove_prefix(split + 1);
        }
        if (end == std::string_view::npos) break;
        expected.remove_prefix(end + 1);
    }
    return false;
}

bool compare(std::string_view op, std::string_view first, std::string_view second) {
    if (op == "EQUAL") return first == second;
    if (op == "DIFFERENT") return first != second;
    if (op == "BOOL") return first == "1";
    if (op == "RAISE") return expected_exception(first, second);
    try {
        if (op == "GREATER") return std::stold(std::string(first)) > std::stold(std::string(second));
        if (op == "GE") return std::stold(std::string(first)) >= std::stold(std::string(second));
        if (op == "LESS") return std::stold(std::string(first)) < std::stold(std::string(second));
        if (op == "LE") return std::stold(std::string(first)) <= std::stold(std::string(second));
    } catch (const std::exception&) { return false; }
    throw std::runtime_error("Unknown native process assertion operation");
}

int launch(const fs::path& root, std::string_view suite,
           const fs::path& trace, const std::vector<std::string>& args) {
    std::vector<std::string> argv = {"python3",
        (root / "tests/native_process_fixture_bridge.py").string(), root.string(),
        std::string(suite), trace.string()};
    argv.insert(argv.end(), args.begin(), args.end());
    std::vector<char*> pointers;
    for (auto& item : argv) pointers.push_back(item.data());
    pointers.push_back(nullptr);
    const auto pid = ::fork();
    if (pid < 0) throw std::runtime_error("Could not fork test fixture adapter");
    if (pid == 0) {
        ::execvp("python3", pointers.data());
        _exit(127);
    }
    int status = 0;
    pid_t waited;
    do { waited = ::waitpid(pid, &status, 0); } while (waited < 0 && errno == EINTR);
    if (waited != pid || !WIFEXITED(status)) return 1;
    return WEXITSTATUS(status);
}
}  // namespace

int main(int argc, char** argv) {
    if (argc == 2 && std::string_view(argv[1]) == "--self-test") {
        struct Sample { std::string_view op, lhs, rhs; bool expected; };
        constexpr Sample samples[] = {
            {"EQUAL", "abc", "abc", true}, {"EQUAL", "abc", "xyz", false},
            {"DIFFERENT", "abc", "xyz", true}, {"DIFFERENT", "abc", "abc", false},
            {"BOOL", "1", "label", true}, {"BOOL", "0", "label", false},
            {"RAISE", "ValueError", "ValueError,Exception,BaseException", true},
            {"RAISE", "OSError", "ValueError,Exception,BaseException", false},
            {"GREATER", "3", "2", true}, {"GREATER", "2", "2", false},
            {"GE", "2", "2", true}, {"GE", "1", "2", false},
            {"LESS", "1", "2", true}, {"LESS", "2", "2", false},
            {"LE", "2", "2", true}, {"LE", "3", "2", false},
        };
        for (const auto& sample : samples) {
            if (compare(sample.op, sample.lhs, sample.rhs) != sample.expected) {
                std::cerr << "Native comparison self-check failed: " << sample.op << '\n';
                return 1;
            }
        }
        if (from_hex("6463323468") != "dc24h") return 1;
        std::cout << "PASS native process comparisons (" << std::size(samples)
                  << " cases) and trace decoder\n";
        return 0;
    }
    if (argc < 4) {
        std::cerr << "Usage: native_process_assertion_tests ROOT SUITE [PROCESS-ARGS...]\n";
        return 2;
    }
    try {
        const auto root = fs::absolute(argv[1]);
        const std::string suite = argv[2];
        std::set<std::string> required;
        for (const auto& entry : cases)
            if (entry.suite == suite) required.emplace(entry.name);
        if (required.empty()) throw std::runtime_error("Unknown process suite");
        Temp scratch;
        const bool external = std::string_view(argv[3]) == "--verify-trace";
        if (external && argc != 5) throw std::runtime_error("Expected one trace path");
        const auto trace = external ? fs::path(argv[4]) : scratch.path / "assertions.tsv";
        int status = 0;
        if (!external) {
            std::vector<std::string> args;
            for (int i = 3; i < argc; ++i) args.emplace_back(argv[i]);
            status = launch(root, suite, trace, args);
        }
        std::ifstream stream(trace);
        if (!stream) throw std::runtime_error("Fixture produced no assertion trace");
        std::map<std::string, std::size_t> observations;
        std::map<std::string, std::string> finished;
        std::string current, line;
        int failures = 0;
        while (std::getline(stream, line)) {
            const auto fields = parts(line);
            if (fields.size() < 2 || !required.contains(fields[1])) {
                std::cerr << "Malformed or unregistered process assertion event\n";
                ++failures; continue;
            }
            const auto& name = fields[1];
            if (fields[0] == "BEGIN") {
                if (!current.empty() || observations.contains(name)) ++failures;
                current = name;
                observations[name] = 0;
            } else if (fields[0] == "PASS" || fields[0] == "FAIL" || fields[0] == "SKIP") {
                if (current != name || finished.contains(name)) ++failures;
                finished[name] = fields[0];
                current.clear();
            } else {
                if (fields.size() < 4 || current != name) {
                    ++failures; continue;
                }
                const auto lhs = from_hex(fields[2]);
                const auto rhs = from_hex(fields[3]);
                if (!compare(fields[0], lhs, rhs)) {
                    std::cerr << "FAIL " << suite << '.' << name << ": " << fields[0] << '\n';
                    ++failures;
                }
                ++observations[name];
            }
        }
        for (const auto& name : required) {
            const auto result = finished.find(name);
            if (result == finished.end()) {
                std::cerr << "FAIL " << suite << '.' << name << ": never completed\n";
                ++failures;
            } else if (result->second == "FAIL") {
                std::cerr << "FAIL " << suite << '.' << name << ": fixture exception\n";
                ++failures;
            } else if (result->second != "SKIP" && observations[name] == 0) {
                std::cerr << "FAIL " << suite << '.' << name << ": no assertions observed\n";
                ++failures;
            } else {
                std::cout << result->second << ' ' << suite << '.' << name << " ("
                          << observations[name] << " assertions)\n";
            }
        }
        if (status != 0) {
            std::cerr << "Fixture process exited with " << status << '\n';
            ++failures;
        }
        std::cout << "Native process cases: " << (required.size() - std::min<std::size_t>(failures, required.size()))
                  << '/' << required.size() << " passed\n";
        return failures ? 1 : 0;
    } catch (const std::exception& error) {
        std::cerr << "Native process assertion setup failed: " << error.what() << '\n';
        return 2;
    }
}
