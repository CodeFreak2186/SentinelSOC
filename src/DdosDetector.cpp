#include "DdosDetector.h"
#include <iostream>
#include <fstream>

/* ================= CONSTRUCTOR & CONFIG ================= */

DdosDetector::DdosDetector(const Config& cfg)
        : config_(cfg) {}

void DdosDetector::setBotnetThreshold(std::size_t value) {
    botnetThreshold_ = value;
}

/* ================= SEVERITY ================= */

DdosDetector::AttackSeverity
DdosDetector::classifySeverity(std::size_t rate) const {
    if (rate >= 500)
        return AttackSeverity::SEVERE;
    if (rate > config_.maxRequestsPerWindow)
        return AttackSeverity::DDOS;
    return AttackSeverity::SUSPICIOUS;
}

/* ================= BLACKLIST ================= */

bool DdosDetector::isBlacklisted(const std::string& ip,
                                 std::chrono::system_clock::time_point now) {
    auto it = perIpStats_.find(ip);
    if (it == perIpStats_.end()) return false;

    if (!it->second.blacklisted) return false;

    if (now >= it->second.blacklistedUntil) {
        it->second.blacklisted = false;
        it->second.trustScore = 60;  // partial recovery
        blacklist_.erase(ip);
        std::cout << "[UNBLOCKED] IP " << ip << "\n";
        return false;
    }

    return true;
}

/* ================= AI TRUST SYSTEM ================= */

bool DdosDetector::applyTrustPenalty(const std::string& ip,
                                     int penalty,
                                     std::chrono::system_clock::time_point now) {
    auto& stats = perIpStats_[ip];
    stats.trustScore -= penalty;

    if (stats.trustScore < 30) {
        addToBlacklist(ip, 0, AttackSeverity::SEVERE, now);
        return true;
    }

    return false;
}

/* ================= LAYER 3/4 ================= */

void DdosDetector::processRequest(const std::string& ip,
                                  std::chrono::system_clock::time_point timestamp) {

    if (isBlacklisted(ip, timestamp)) return;

    auto& stats = perIpStats_[ip];
    auto& q = stats.timestamps;

    q.push_back(timestamp);

    const auto windowStart = timestamp - config_.windowSize;
    while (!q.empty() && q.front() < windowStart)
        q.pop_front();

    std::size_t currentRate = q.size();

    if (currentRate > config_.maxRequestsPerWindow) {
        applyTrustPenalty(ip, 10, timestamp);
    } else {
        stats.trustScore = std::min(100, stats.trustScore + 1);
    }

    detectBotnetAttack(timestamp);
}

/* ================= BOTNET ================= */

bool DdosDetector::detectBotnetAttack(std::chrono::system_clock::time_point now) {
    std::size_t activeIps = 0;

    for (const auto& pair : perIpStats_) {
        auto q = pair.second.timestamps;
        const auto windowStart = now - config_.windowSize;

        while (!q.empty() && q.front() < windowStart)
            q.pop_front();

        if (!q.empty())
            activeIps++;
    }

    if (activeIps >= botnetThreshold_) {
        std::cout << "\n🚨 BOTNET ATTACK DETECTED 🚨\n";
        return true;
    }

    return false;
}

/* ================= LAYER 7 AI WAF ================= */

void DdosDetector::processRequestLayer7(const std::string& ip,
                                        const std::string& endpoint,
                                        std::chrono::system_clock::time_point timestamp) {

    if (isBlacklisted(ip, timestamp)) return;

    auto& stats = perIpStats_[ip];
    auto& q = stats.endpointHits[endpoint];

    q.push_back(timestamp);

    const auto windowStart = timestamp - config_.windowSize;
    while (!q.empty() && q.front() < windowStart)
        q.pop_front();

    std::size_t rate = q.size();

    int penalty = 0;
    if (endpoint == "/login") penalty = 25;
    else if (endpoint == "/api") penalty = 15;
    else if (endpoint == "/admin") penalty = 40;

    if (rate > 10) {
        applyTrustPenalty(ip, penalty, timestamp);
    }
}

/* ================= FIREWALL ================= */

void DdosDetector::generateFirewallRules(const std::string& ip) {
    std::string win =
        "netsh advfirewall firewall add rule name=\"DDOS_BLOCK_" + ip +
        "\" dir=in action=block remoteip=" + ip;

    std::string linux =
        "iptables -A INPUT -s " + ip + " -j DROP";

    std::ofstream out("firewall_rules.txt", std::ios::app);
    out << "IP: " << ip << "\n";
    out << "Windows: " << win << "\n";
    out << "Linux  : " << linux << "\n";
    out << "---------------------------------------\n";
    out.close();

    std::cout << "\n🔥 FIREWALL RULES GENERATED FOR " << ip << " 🔥\n";
}

/* ================= AUTO BLOCK ================= */

void DdosDetector::addToBlacklist(const std::string& ip,
                                  std::size_t,
                                  AttackSeverity,
                                  std::chrono::system_clock::time_point now) {

    auto& stats = perIpStats_[ip];
    if (stats.blacklisted) return;

    stats.blacklisted = true;
    stats.blacklistedUntil = now + config_.blacklistDuration;

    blacklist_.insert(ip);
    generateFirewallRules(ip);

    std::cout << "\n=== 🚨 AI AUTO-BLOCK ACTIVATED 🚨 ===\n";
    std::cout << "IP: " << ip << "\n";
}

/* ================= DASHBOARD ================= */

std::vector<std::tuple<std::string, std::size_t, DdosDetector::AttackSeverity, bool>>
DdosDetector::getLiveStatus(std::chrono::system_clock::time_point now) const {

    std::vector<std::tuple<std::string, std::size_t, AttackSeverity, bool>> result;

    for (const auto& pair : perIpStats_) {
        const auto& ip = pair.first;
        const auto& stats = pair.second;

        auto qCopy = stats.timestamps;
        const auto windowStart = now - config_.windowSize;

        while (!qCopy.empty() && qCopy.front() < windowStart)
            qCopy.pop_front();

        std::size_t rate = qCopy.size();
        AttackSeverity sev = classifySeverity(rate);
        bool isBlk = blacklist_.count(ip) > 0;

        result.emplace_back(ip, rate, sev, isBlk);
    }

    return result;
}

/* ================= REPORTS ================= */

const std::vector<DdosDetector::DetectionEvent>&
DdosDetector::getDetections() const {
    return detections_;
}

std::vector<std::string> DdosDetector::getBlacklistedIPs() const {
    return {blacklist_.begin(), blacklist_.end()};
}

void DdosDetector::exportCsvReport(const std::string& filename) const {
    std::ofstream out(filename);
    out << "IP,Rate,Severity\n";
    for (const auto& e : detections_) {
        out << e.ip << "," << e.currentRate << "," << (int)e.severity << "\n";
    }
    out.close();
}
