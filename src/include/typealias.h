#pragma once

#include <array>
#include <cstdint>
#include <span>
#include <vector>

namespace xlog {
using Buffer = std::vector<std::uint8_t>;
using BufferView = std::span<const std::uint8_t>;
using PrivateKey = std::array<std::uint8_t, 32>;
} // namespace xlog
