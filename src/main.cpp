#include "files.hpp"
#include <cstdio>
#include <print>

int main(int argc, char **argv) {
  try {
    const auto options = xlog::parseOptions(argc, argv);
    if (options.help) {
      std::println("Usage: xlog [--config FILE] [--private-key HEX] [--] "
                   "[INPUT [OUTPUT]]\n"
                   "INPUT defaults to the current directory. OUTPUT applies to "
                   "a single file.\n"
                   "--config reads private_key from FILE. --private-key "
                   "overrides that key.");
    } else {
      xlog::decodeFiles(options);
    }
  } catch (const std::exception &error) {
    std::println(stderr, "xlog: {}", error.what());
    return 1;
  }
}
