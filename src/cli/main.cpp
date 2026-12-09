#include "pax/cli.hpp"

#include <iostream>

int main(int argc, char** argv) {
    return pax::cli::CliRunner::run(argc, argv, std::cout, std::cerr, true);
}
