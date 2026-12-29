#pragma once

// inet_pton, inet_ntop and the address types used by the shared protocol.
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif
