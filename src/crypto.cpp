#include "crypto.hpp"
#include "bytes.hpp"
#include "uECC.h"
#include <algorithm>
#include <stdexcept>

namespace xlog {
void decryptPayload(Buffer &data, BufferView publicKey,
                    const PrivateKey &privateKey) {
  PrivateKey secret{};
  const auto curve = uECC_secp256k1();
  if (publicKey.size() != 64 || !uECC_valid_public_key(publicKey.data(), curve))
    throw std::runtime_error("invalid ECDH public key");
  if (!uECC_shared_secret(publicKey.data(), privateKey.data(), secret.data(),
                          curve)) {
    // micro-ecc's ladder can return infinity for the boundary scalars.
    // Both P and -P have the same affine x coordinate.
    PrivateKey one{};
    one.back() = 1;
    auto minusOne = curveOrder;
    --minusOne.back();
    if (privateKey != one && privateKey != minusOne)
      throw std::runtime_error("ECDH shared secret computation failed");
    std::copy_n(publicKey.begin(), secret.size(), secret.begin());
  }

  std::array<uint32_t, 4> key;
  for (size_t i = 0; i < key.size(); ++i)
    key[i] = read32(BufferView(secret).subspan(i * 4));

  for (size_t offset = 0; data.size() - offset >= 8; offset += 8) {
    auto block = std::span(data).subspan(offset, 8);
    auto left = read32(block);
    auto right = read32(block.subspan(4));
    constexpr uint32_t delta = 0x9e3779b9;
    uint32_t sum = delta * 16u;
    for (int round = 0; round < 16; ++round) {
      right -= ((left << 4) + key[2]) ^ (left + sum) ^ ((left >> 5) + key[3]);
      left -= ((right << 4) + key[0]) ^ (right + sum) ^ ((right >> 5) + key[1]);
      sum -= delta;
    }
    for (int i = 0; i < 4; ++i) {
      block[i] = static_cast<uint8_t>(left >> (8 * i));
      block[i + 4] = static_cast<uint8_t>(right >> (8 * i));
    }
  }
}
} // namespace xlog
