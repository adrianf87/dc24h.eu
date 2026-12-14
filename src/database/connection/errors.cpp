#include "internal.hpp"

namespace dc24h::database::connection_detail {

namespace {
bool lost(unsigned int code, const char* state) noexcept {
    return code == CR_SERVER_GONE_ERROR || code == CR_SERVER_LOST ||
        code == CR_COMMANDS_OUT_OF_SYNC || code == CR_MALFORMED_PACKET ||
        code == CR_ERR_NET_READ || code == CR_ERR_NET_WRITE || code == CR_ERR_NET_UNCOMPRESS ||
        code == CR_SERVER_LOST_EXTENDED || (state && state[0] == '0' && state[1] == '8');
}
} // namespace

bool uncertain(Operation operation) noexcept {
    return operation == Operation::execute || operation == Operation::fetch || operation == Operation::commit;
}
Error native_error(unsigned int code, const char* state, Operation operation) {
    auto kind = ErrorKind::statement;
    if (lost(code, state)) { kind = ErrorKind::connection; }
    else if (code == 1205 || code == 1213) { kind = ErrorKind::conflict; }
    else if (state && state[0] == '2' && state[1] == '3') { kind = ErrorKind::constraint; }
    return Error(kind, operation, code, kind == ErrorKind::connection && uncertain(operation));
}

} // namespace dc24h::database::connection_detail
