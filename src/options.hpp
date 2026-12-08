#pragma once

#include "typealias.h"
#include <filesystem>
#include <optional>

namespace xlog {
struct Options {
  std::filesystem::path input = ".";
  std::optional<std::filesystem::path> output;
  std::optional<PrivateKey> privateKey;
  bool help = false;
};

Options parseOptions(int argc, char **argv);
} // namespace xlog
