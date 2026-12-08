#pragma once
#include "typealias.h"
#include <optional>

namespace xlog {
std::optional<Buffer> decode(BufferView input,
                             const std::optional<PrivateKey> &key);
}
