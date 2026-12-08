#include "decoder.hpp"
#include "bytes.hpp"
#include "compression.hpp"
#include "crypto.hpp"
#include <format>
#include <iterator>
#include <stdexcept>
#include <utility>

namespace xlog {
namespace {
enum class Format : uint8_t {
  xorPlain = 1,
  xorDeflate,
  seqXorPlain,
  seqXorDeflate,
  chunkedXorDeflate,
  syncZlib,
  asyncCryptZlib,
  syncPlainZlib,
  asyncPlainZlib,
  syncZstd,
  syncPlainZstd,
  asyncCryptZstd,
  asyncPlainZstd
};
using enum Format;

struct Record {
  Format format;
  uint16_t seq;
  BufferView publicKey;
  BufferView payload;
  size_t size;
};

std::optional<Record> parseRecord(BufferView input) {
  if (input.empty() || input.front() < std::to_underlying(xorPlain) ||
      input.front() > std::to_underlying(asyncPlainZstd))
    return {};
  const auto format = static_cast<Format>(input[0]);
  const size_t prefix = format <= xorDeflate ? 1 : 5;
  const size_t keySize = format >= syncZlib ? 64 : 0;
  const auto header = prefix + 4 + keySize;
  if (input.size() <= header)
    return {};
  const auto length = read32(input.subspan(prefix));
  if (length >= input.size() - header || input[header + length] != 0)
    return {};
  const uint16_t seq = prefix == 1 ? 0 : read16(input.subspan(1));
  return Record{format, seq, input.subspan(prefix + 4, keySize),
                input.subspan(header, length), header + length + 1};
}

Buffer joinChunks(BufferView data) {
  Buffer result;
  while (!data.empty()) {
    if (data.size() < 2)
      throw std::runtime_error("incomplete chunk header");
    const auto length = read16(data);
    data = data.subspan(2);
    if (length > data.size())
      throw std::runtime_error("incomplete chunk payload");
    result.append_range(data.first(length));
    data = data.subspan(length);
  }
  return result;
}

Buffer unpack(const Record &record, const std::optional<PrivateKey> &key) {
  const auto format = record.format;
  if (format == asyncPlainZlib)
    return inflateRaw(record.payload);
  if (format == asyncPlainZstd)
    return decompressZstd(record.payload);
  Buffer data = format == chunkedXorDeflate
                    ? joinChunks(record.payload)
                    : Buffer(std::from_range, record.payload);
  if (format <= chunkedXorDeflate) {
    const uint8_t mask =
        0xcc ^ std::to_underlying(format) ^
        static_cast<uint8_t>(format <= xorDeflate ? data.size() : record.seq);
    for (auto &byte : data)
      byte ^= mask;
    if (format != xorPlain && format != seqXorPlain)
      return inflateRaw(data);
  } else if (format == asyncCryptZlib || format == asyncCryptZstd) {
    if (!key)
      throw std::runtime_error(
          "encrypted record requires --config or --private-key");
    decryptPayload(data, record.publicKey, *key);
    return format == asyncCryptZlib ? inflateRaw(data) : decompressZstd(data);
  }
  return data;
}
} // namespace

std::optional<Buffer> decode(BufferView input,
                             const std::optional<PrivateKey> &key) {
  std::optional<Buffer> output;
  int previous = 0;
  size_t skipped = 0;
  while (!input.empty()) {
    const auto record = parseRecord(input);
    // Confirm the initial alignment with a second header or the end of the
    // file.
    if (!record || (!output && record->size < input.size() &&
                    !parseRecord(input.subspan(record->size)))) {
      input = input.subspan(1);
      ++skipped;
      continue;
    }
    if (!output)
      output.emplace();
    else if (skipped)
      std::format_to(std::back_inserter(*output), "decode error len = {}",
                     skipped);
    if (record->seq != 0) {
      if (previous && record->seq != 1 && record->seq != previous + 1)
        std::format_to(std::back_inserter(*output),
                       "decode log seq:{}-{} is missing\n", previous + 1,
                       record->seq - 1);
      previous = record->seq;
    }
    output->append_range(unpack(*record, key));
    skipped = 0;
    input = input.subspan(record->size);
  }
  return output;
}
} // namespace xlog
