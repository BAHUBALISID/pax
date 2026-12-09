#include "pax/cli.hpp"

#ifndef _WIN32
#include <csignal>
#endif
#include <iostream>

int main(int argc, char** argv) {
#ifndef _WIN32
    std::signal(SIGPIPE, SIG_IGN);
#endif
    return pax::cli::CliRunner::run(argc, argv, std::cout, std::cerr, true);
}
