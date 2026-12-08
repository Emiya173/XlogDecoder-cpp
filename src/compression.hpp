#pragma once
#include "typealias.h"

namespace xlog {
Buffer inflateRaw(BufferView data);
Buffer decompressZstd(BufferView data);
} // namespace xlog
