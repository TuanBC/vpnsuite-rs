// Writes messages to the daemon, and waits for its answers. See main.cpp for the
// protocol.
#pragma once

#include <openvpn/common/jsonlib.hpp>
#include <openvpn/tun/builder/capture.hpp>

#include <chrono>
#include <condition_variable>
#include <iostream>
#include <map>
#include <mutex>
#include <string>

#ifndef HAVE_JSON
#error "ovpn3-engine needs jsoncpp"
#endif

constexpr auto ACK_TIMEOUT = std::chrono::seconds(30);

inline void emit(const Json::Value &message)
{
    static std::mutex mutex;
    static const Json::StreamWriterBuilder builder = []
    {
        Json::StreamWriterBuilder b;
        b["indentation"] = "";
        return b;
    }();
    const std::string line = Json::writeString(builder, message) + "\n";
    std::lock_guard<std::mutex> lock(mutex);
    std::cout << line << std::flush;
    if (!std::cout)
        _exit(1); // the daemon is gone
}

inline void emit_log(const std::string &text)
{
    Json::Value m;
    m["t"] = "log";
    m["text"] = text;
    emit(m);
}

inline void emit_exit(bool error, const std::string &message)
{
    Json::Value m;
    m["t"] = "exit";
    m["error"] = error;
    m["message"] = message;
    emit(m);
}

// Requests that block a core callback until the daemon answers.
class Acks
{
  public:
    bool request(Json::Value message)
    {
        std::unique_lock<std::mutex> lock(mutex_);
        const int id = next_id_++;
        message["id"] = id;
        emit(message);
        const bool answered = cv_.wait_for(lock, ACK_TIMEOUT, [&]
                                           { return closed_ || results_.count(id) != 0; });
        if (!answered || closed_)
            return false;
        const bool ok = results_[id];
        results_.erase(id);
        return ok;
    }

    void resolve(int id, bool ok)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        results_[id] = ok;
        cv_.notify_all();
    }

    // Release every waiter; called when stopping.
    void close()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        closed_ = true;
        cv_.notify_all();
    }

  private:
    std::mutex mutex_;
    std::condition_variable cv_;
    std::map<int, bool> results_;
    int next_id_ = 1;
    bool closed_ = false;
};

// Hand the pushed configuration to the daemon, which sets up addresses, routes and
// DNS. Returns whether that worked.
inline bool request_tunnel(Acks &acks, const std::string &dev, const openvpn::TunBuilderCapture &config)
{
    Json::Value m;
    m["t"] = "tun";
    m["dev"] = dev;
    m["config"] = config.to_json();
    return acks.request(m);
}
