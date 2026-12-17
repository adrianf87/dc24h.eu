#include "renewal.hpp"

#include <unistd.h>

int main() {
    using dc24h::tls_renewal::worker;
    ::execl(worker, worker, "deploy-hook", static_cast<char*>(nullptr));
    return 1;
}
