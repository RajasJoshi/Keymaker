// Air capture: a log of every chunk that crossed the (simulated) radio, i.e.
// what a BLE sniffer would see. Evidence that no credential travels in clear.
#pragma once

#include "keymaker/bytes.hpp"
#include "keymaker/error.hpp"

#include <chrono>
#include <fstream>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>

namespace keymaker::link {

class Capture {
  public:
    static Result<std::shared_ptr<Capture>> create(const std::string& path);

    /// Record one chunk. `dir` is "C->D" or "D->C". Thread-safe.
    void record(std::string_view dir, ByteView chunk);

  private:
    explicit Capture(std::ofstream out) : out_(std::move(out)) {}
    std::mutex mu_;
    std::ofstream out_; // guarded by mu_
    std::chrono::steady_clock::time_point t0_ = std::chrono::steady_clock::now();
};

} // namespace keymaker::link
