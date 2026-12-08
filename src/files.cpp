#include "files.hpp"
#include "decoder.hpp"
#include <algorithm>
#include <exception>
#include <exec/static_thread_pool.hpp>
#include <fstream>
#include <limits>
#include <stdexcept>
#include <stdexec/execution.hpp>
#include <thread>
#include <utility>

namespace xlog {
namespace fs = std::filesystem;
namespace {
void decodeFile(const fs::path &input, const fs::path &output,
                const std::optional<PrivateKey> &key) {
  if (!fs::is_regular_file(input))
    throw std::runtime_error("expected an input file: " + input.string());
  if (fs::exists(output) && fs::equivalent(input, output))
    throw std::runtime_error("input and output refer to the same file");
  std::ifstream file(input, std::ios::binary | std::ios::ate);
  const auto length = file.tellg();
  if (length < 0 || static_cast<uintmax_t>(length) > Buffer{}.max_size() ||
      length > std::numeric_limits<std::streamsize>::max())
    throw std::runtime_error("cannot read input: " + input.string());
  Buffer bytes(static_cast<size_t>(length));
  file.seekg(0);
  if (!file.read(reinterpret_cast<char *>(bytes.data()), length))
    throw std::runtime_error("cannot read input: " + input.string());
  std::optional<Buffer> decoded;
  try {
    decoded = decode(bytes, key);
  } catch (const std::runtime_error &e) {
    throw std::runtime_error(input.string() + ": " + e.what());
  }
  if (!decoded)
    return;
  std::ofstream out(output, std::ios::binary);
  out.write(reinterpret_cast<const char *>(decoded->data()), decoded->size());
  out.close();
  if (!out)
    throw std::runtime_error("cannot write output: " + output.string());
}
} // namespace

void decodeFiles(const Options &options) {
  if (!fs::is_directory(options.input)) {
    auto output = options.input;
    output += ".log";
    decodeFile(options.input, options.output.value_or(output),
               options.privateKey);
    return;
  }
  if (options.output)
    throw std::runtime_error("output path requires a single input file");
  std::vector<fs::path> files;
  for (const auto &entry : fs::directory_iterator(options.input))
    if (entry.is_regular_file() && entry.path().extension() == ".xlog")
      files.push_back(entry.path());
  if (files.empty())
    return;
  const auto workers = std::min<std::size_t>(
      files.size(), std::max(1u, std::thread::hardware_concurrency()));
  exec::static_thread_pool pool(static_cast<std::uint32_t>(workers));

  // Finish independent files even when decoding one of them fails.
  std::vector<std::exception_ptr> errors(files.size());
  auto batch =
      stdexec::schedule(pool.get_scheduler()) |
      stdexec::bulk(stdexec::par, files.size(), [&](std::size_t i) noexcept {
        try {
          auto output = files[i];
          output += ".log";
          decodeFile(files[i], output, options.privateKey);
        } catch (...) {
          errors[i] = std::current_exception();
        }
      });
  if (!stdexec::sync_wait(std::move(batch)))
    throw std::runtime_error("directory decoding stopped");
  for (const auto &error : errors)
    if (error)
      std::rethrow_exception(error);
}
} // namespace xlog
