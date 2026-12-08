#include "options.hpp"
#include "crypto.hpp"

#include <charconv>
#include <fstream>
#include <stdexcept>
#include <string_view>

namespace xlog {
namespace {
std::string_view trim(std::string_view text) {
  constexpr auto spaces = " \t\r\n";
  const auto first = text.find_first_not_of(spaces);
  if (first == text.npos)
    return {};
  return text.substr(first, text.find_last_not_of(spaces) - first + 1);
}

PrivateKey parseKey(std::string_view value) {
  PrivateKey key{};
  if (value.size() != 2 * key.size())
    throw std::runtime_error("private key must contain 64 hexadecimal digits");
  for (auto &byte : key) {
    const auto end = value.data() + 2;
    const auto [ptr, error] = std::from_chars(value.data(), end, byte, 16);
    if (error != std::errc{} || ptr != end)
      throw std::runtime_error("invalid hexadecimal private key");
    value.remove_prefix(2);
  }
  // A secp256k1 scalar must be in [1, n).
  if (key == PrivateKey{} || key >= curveOrder)
    throw std::runtime_error("private key outside the secp256k1 scalar range");
  return key;
}

PrivateKey readConfig(const std::filesystem::path &path) {
  std::ifstream file(path);
  if (!file)
    throw std::runtime_error("cannot open config: " + path.string());
  std::optional<PrivateKey> key;
  for (std::string line; std::getline(file, line);) {
    const auto text = trim(line);
    if (text.empty() || text.starts_with('#'))
      continue;
    const auto equals = text.find('=');
    if (equals == text.npos || trim(text.substr(0, equals)) != "private_key" ||
        key)
      throw std::runtime_error(
          "expected a single private_key setting in config");
    key = parseKey(trim(text.substr(equals + 1)));
  }
  if (file.bad())
    throw std::runtime_error("cannot read config");
  if (!key)
    throw std::runtime_error("missing private_key in config");
  return *key;
}
} // namespace

Options parseOptions(int argc, char **argv) {
  Options options;
  std::optional<std::filesystem::path> config;
  std::optional<PrivateKey> cliKey;
  int paths = 0;
  bool positional = false;
  for (int i = 1; i < argc; ++i) {
    std::string_view arg(argv[i]);
    if (!positional && arg == "--") {
      positional = true;
    } else if (!positional && (arg == "--help" || arg == "-h")) {
      options.help = true;
      return options;
    } else if (!positional && (arg == "--config" || arg == "--private-key")) {
      if (++i == argc)
        throw std::runtime_error("missing value for " + std::string(arg));
      if (arg == "--config")
        config = argv[i];
      else
        cliKey = parseKey(argv[i]);
    } else if (!positional && arg.starts_with('-')) {
      throw std::runtime_error("unknown option (see --help)");
    } else if (++paths == 1) {
      options.input = arg;
    } else if (paths == 2) {
      options.output = arg;
    } else {
      throw std::runtime_error("expected at most two paths (see --help)");
    }
  }
  if (config)
    options.privateKey = readConfig(*config);
  if (cliKey)
    options.privateKey = cliKey;
  return options;
}
} // namespace xlog
