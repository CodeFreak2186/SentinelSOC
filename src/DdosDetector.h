#ifndef DDOS_DETECTOR_DDOSDETECTOR_H
#define DDOS_DETECTOR_DDOSDETECTOR_H

#include <string>
#include <unordered_map>
#include <deque>
#include <unordered_set>
#include <vector>
#include <chrono>
#include <tuple>

class DdosDetector {
public:
    enum class AttackSeverity {
        SUSPICIOUS,
        DDOS,
        SEVERE
    };

    struct Config {
        std::size_t maxRequestsPerWindow;
        std::chrono::seconds windowSize;
        std::chrono::minutes blacklistDuration;
    };

    struct DetectionEvent {
        std::string ip;
        std::size_t currentRate;
        AttackSeverity severity;
        std::chrono::system_clock::time_point detectedAt;
    };

    explicit DdosDetector(const Config& cfg);

    void processRequest(const std::string& ip,
                        std::chrono::system_clock::time_point timestamp);

    void processRequestLayer7(const std::string& ip,
                              const std::string& endpoint,
                              std::chrono::system_clock::time_point timestamp);

    bool isBlacklisted(const std::string& ip,
                       std::chrono::system_clock::time_point now);

    bool detectBotnetAttack(std::chrono::system_clock::time_point now);

    const std::vector<DetectionEvent>& getDetections() const;
    std::vector<std::string> getBlacklistedIPs() const;

    void exportCsvReport(const std::string& filename) const;

    std::vector<std::tuple<std::string, std::size_t, AttackSeverity, bool>>
    getLiveStatus(std::chrono::system_clock::time_point now) const;

    void setBotnetThreshold(std::size_t value);

private:
    struct IpStats {
        std::deque<std::chrono::system_clock::time_point> timestamps;

        std::unordered_map<std::string,
            std::deque<std::chrono::system_clock::time_point>> endpointHits;

        std::chrono::system_clock::time_point blacklistedUntil{};
        bool blacklisted{false};

        // ✅ AI TRUST SCORE
        int trustScore = 100;
    };

    Config config_;
    std::unordered_map<std::string, IpStats> perIpStats_;
    std::unordered_set<std::string> blacklist_;
    std::vector<DetectionEvent> detections_;

    AttackSeverity classifySeverity(std::size_t rate) const;

    void addToBlacklist(const std::string& ip,
                        std::size_t currentRate,
                        AttackSeverity sev,
                        std::chrono::system_clock::time_point now);

    bool applyTrustPenalty(const std::string& ip,
                           int penalty,
                           std::chrono::system_clock::time_point now);

    void generateFirewallRules(const std::string& ip);

    std::size_t botnetThreshold_ = 20;
};

#endif
