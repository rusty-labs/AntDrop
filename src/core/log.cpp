#include "core/log.hpp"

#include <chrono>
#include <cstdio>
#include <ctime>
#include <iomanip>
#include <sstream>

namespace dft {

const char* log_level_str(LogLevel lvl) {
    switch (lvl) {
        case LogLevel::Info: return "INFO";
        case LogLevel::Net: return "NET";
        case LogLevel::Nat: return "NAT";
        case LogLevel::Crypto: return "CRYPTO";
        case LogLevel::Transfer: return "XFER";
        case LogLevel::Warn: return "WARN";
        case LogLevel::Error: return "ERR";
    }
    return "INFO";
}

Logger& Logger::instance() {
    static Logger inst;
    return inst;
}

void Logger::set_log_file(const std::string& path) {
    std::lock_guard<std::mutex> lk(mu_);
    if (file_.is_open()) file_.close();
    if (!path.empty()) {
        file_.open(path, std::ios::app);
    }
}

void Logger::set_callback(Callback cb) {
    std::lock_guard<std::mutex> lk(mu_);
    callback_ = std::move(cb);
}

void Logger::log(LogLevel lvl, const std::string& msg) {
    auto now = std::chrono::system_clock::now();
    auto tt = std::chrono::system_clock::to_time_t(now);
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()) % 1000;
    std::tm tm_buf{};
    localtime_s(&tm_buf, &tt);

    char ts[32];
    std::snprintf(ts, sizeof(ts), "%02d:%02d:%02d.%03d",
                  tm_buf.tm_hour, tm_buf.tm_min, tm_buf.tm_sec, static_cast<int>(ms.count()));

    LogEntry entry{ts, lvl, msg};
    Callback cb_copy;
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (entries_.size() >= 5000) {
            entries_.erase(entries_.begin(), entries_.begin() + 1000);
        }
        entries_.push_back(entry);
        if (file_.is_open()) {
            file_ << "[" << entry.timestamp << "] [" << log_level_str(lvl) << "] " << msg << "\n";
            file_.flush();
        }
        cb_copy = callback_;
    }
    if (cb_copy) {
        cb_copy(entry);
    }
}

std::vector<LogEntry> Logger::snapshot() const {
    std::lock_guard<std::mutex> lk(mu_);
    return entries_;
}

void Logger::clear() {
    std::lock_guard<std::mutex> lk(mu_);
    entries_.clear();
}

} // namespace dft
