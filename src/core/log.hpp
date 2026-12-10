#pragma once

#include <functional>
#include <mutex>
#include <string>
#include <vector>
#include <fstream>

namespace dft {

enum class LogLevel {
    Info,
    Net,
    Nat,
    Crypto,
    Transfer,
    Warn,
    Error
};

struct LogEntry {
    std::string timestamp;
    LogLevel level;
    std::string message;
};

const char* log_level_str(LogLevel lvl);

class Logger {
public:
    using Callback = std::function<void(const LogEntry&)>;

    static Logger& instance();

    void set_log_file(const std::string& path);
    void set_callback(Callback cb);
    void log(LogLevel lvl, const std::string& msg);
    std::vector<LogEntry> snapshot() const;
    void clear();

private:
    Logger() = default;
    mutable std::mutex mu_;
    std::vector<LogEntry> entries_;
    std::ofstream file_;
    Callback callback_;
};

inline void log_info(const std::string& m) { Logger::instance().log(LogLevel::Info, m); }
inline void log_net(const std::string& m) { Logger::instance().log(LogLevel::Net, m); }
inline void log_nat(const std::string& m) { Logger::instance().log(LogLevel::Nat, m); }
inline void log_crypto(const std::string& m) { Logger::instance().log(LogLevel::Crypto, m); }
inline void log_xfer(const std::string& m) { Logger::instance().log(LogLevel::Transfer, m); }
inline void log_warn(const std::string& m) { Logger::instance().log(LogLevel::Warn, m); }
inline void log_err(const std::string& m) { Logger::instance().log(LogLevel::Error, m); }

} // namespace dft
