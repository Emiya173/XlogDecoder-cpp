#include "compression.hpp"
#include <array>
#include <memory>
#include <stdexcept>
#include <zlib.h>
#include <zstd.h>

namespace xlog {
Buffer inflateRaw(BufferView data) {
  z_stream stream{};
  if (inflateInit2(&stream, -MAX_WBITS) != Z_OK)
    throw std::runtime_error("cannot initialize inflate");
  struct Cleanup {
    z_stream &stream;
    ~Cleanup() { inflateEnd(&stream); }
  } cleanup{stream};

  Buffer result;
  std::array<uint8_t, 16384> chunk;
  stream.next_in = const_cast<Bytef *>(data.data());
  stream.avail_in = static_cast<uInt>(data.size()); // Xlog lengths are uint32.
  while (stream.avail_in || !stream.avail_out) {
    stream.next_out = chunk.data();
    stream.avail_out = chunk.size();
    const auto status = inflate(&stream, Z_SYNC_FLUSH);
    if (status == Z_BUF_ERROR && !stream.avail_in)
      break;
    if (status != Z_OK && status != Z_STREAM_END)
      throw std::runtime_error("invalid deflate payload");
    result.append_range(
        BufferView(chunk).first(chunk.size() - stream.avail_out));
    if (status == Z_STREAM_END)
      break;
  }
  return result;
}

Buffer decompressZstd(BufferView data) {
  std::unique_ptr<ZSTD_DCtx, decltype(&ZSTD_freeDCtx)> context(
      ZSTD_createDCtx(), ZSTD_freeDCtx);
  if (!context)
    throw std::bad_alloc();
  ZSTD_inBuffer in{data.data(), data.size(), 0};
  Buffer result;
  Buffer chunk(ZSTD_DStreamOutSize());
  // Mars can flush the compressor without ending the frame at record
  // boundaries.
  while (in.pos < in.size) {
    ZSTD_outBuffer out{chunk.data(), chunk.size(), 0};
    const auto before = in.pos;
    const auto status = ZSTD_decompressStream(context.get(), &out, &in);
    if (ZSTD_isError(status) || (before == in.pos && !out.pos))
      throw std::runtime_error("invalid zstd payload");
    result.append_range(BufferView(chunk).first(out.pos));
  }
  return result;
}
} // namespace xlog
