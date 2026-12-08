#pragma once
#include "typealias.h"

namespace xlog {
inline uint16_t read16(BufferView bytes) {
  return bytes[0] | (uint16_t(bytes[1]) << 8);
}
inline uint32_t read32(BufferView bytes) {
  return read16(bytes) | (uint32_t(read16(bytes.subspan(2))) << 16);
}
} // namespace xlog
