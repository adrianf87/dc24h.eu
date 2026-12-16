#include <cstdio>
#include <unistd.h>
#include <vector>

int main(int argc, char** argv) {
    char node[] = "/opt/dc24h/node24/bin/node";
    char script[] = "/opt/dc24h/webadmin/dist/stage4-init.mjs";
    std::vector<char*> arguments{node, script};
    arguments.insert(arguments.end(), argv + 1, argv + argc + 1);
    ::execv(node, arguments.data());
    std::perror(node);
    return 127;
}
