#include <iostream>
#include <fstream>
#include <thread>
#include <chrono>
#include <iomanip>
#include <regex>
#include <atomic>
#include <conio.h>
#include <sstream>

#include "DdosDetector.h"

/* ================= CONFIG LOADER ================= */

bool loadConfig(const std::string& path,
                std::size_t& maxReq,
                int& windowSec,
                int& blacklistMin,
                std::size_t& botnetThresh) {

    std::ifstream in(path);
    if (!in) {
        std::cout << "[WARN] config.txt not found. Using DEFAULT values.\n";
        return false;
    }

    std::string line;
    while (std::getline(in, line)) {
        if (line.empty() || line[0] == '#') continue;

        std::istringstream iss(line);
        std::string key;
        if (std::getline(iss, key, '=')) {
            std::string value;
            std::getline(iss, value);

            if (key == "MAX_REQUESTS_PER_WINDOW") maxReq = std::stoul(value);
            else if (key == "WINDOW_SECONDS") windowSec = std::stoi(value);
            else if (key == "BLACKLIST_MINUTES") blacklistMin = std::stoi(value);
            else if (key == "BOTNET_THRESHOLD") botnetThresh = std::stoul(value);
        }
    }

    std::cout << "[OK] Loaded configuration from config.txt\n";
    return true;
}

/* ================= SIMULATION ================= */

void runSimulation(DdosDetector& detector) {
    using namespace std::chrono;

    std::cout << "Running Simulation...\n\n";

    for (int i = 0; i < 40; ++i)
        detector.processRequestLayer7("99.88.77.66", "/login", system_clock::now());

    for (int i = 1; i <= 25; ++i) {
        std::string ip = "103.11.22." + std::to_string(i);
        for (int r = 0; r < 5; ++r)
            detector.processRequestLayer7(ip, "/api", system_clock::now());
    }
}

/* ================= REAL LOG MODE ================= */

void runFromLogFile(DdosDetector& detector, const std::string& path) {
    std::ifstream in(path);
    std::regex logPattern(R"(^(\S+).+\"(GET|POST|PUT|DELETE)\s+(\S+))");

    if (!in) {
        std::cout << "❌ Failed to open log file.\n";
        return;
    }

    std::string line;
    while (std::getline(in, line)) {
        std::smatch match;
        if (std::regex_search(line, match, logPattern)) {
            detector.processRequestLayer7(
                match[1], match[3],
                std::chrono::system_clock::now()
            );
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
    }
}

/* ================= DASHBOARD ================= */

void showDashboard(DdosDetector& detector, std::atomic<bool>& running) {
    using namespace std::chrono;

    while (running) {
        auto data = detector.getLiveStatus(system_clock::now());
        system("cls");

        std::cout << "================ LIVE SOC DASHBOARD ================\n";
        std::cout << "Press Q to Quit\n\n";

        std::cout << std::setw(18) << "IP"
                  << std::setw(10) << "RATE"
                  << std::setw(12) << "STATUS"
                  << std::setw(10) << "BLOCK\n";
        std::cout << "----------------------------------------------------\n";

        for (const auto& row : data) {
            std::string status =
                (std::get<2>(row) == DdosDetector::AttackSeverity::SEVERE ? "SEVERE" :
                 std::get<2>(row) == DdosDetector::AttackSeverity::DDOS ? "DDOS" : "SAFE");

            std::cout << std::setw(18) << std::get<0>(row)
                      << std::setw(10) << std::to_string(std::get<1>(row)) + "/s"
                      << std::setw(12) << status
                      << std::setw(10) << (std::get<3>(row) ? "YES" : "NO") << "\n";
        }

        if (_kbhit()) {
            char key = _getch();
            if (key == 'q' || key == 'Q') {
                running = false;
                break;
            }
        }

        std::this_thread::sleep_for(seconds(1));
    }
}

/* ================= MAIN ================= */

int main() {
    std::size_t maxReq = 100;
    int windowSec = 1;
    int blacklistMin = 5;
    std::size_t botnetThresh = 20;

    loadConfig("config.txt", maxReq, windowSec, blacklistMin, botnetThresh);

    DdosDetector detector({
        maxReq,
        std::chrono::seconds(windowSec),
        std::chrono::minutes(blacklistMin)
    });

    detector.setBotnetThreshold(botnetThresh);

    std::atomic<bool> running(true);

    int choice;
    std::cout << "1. Simulation\n2. Real Log\nChoice: ";
    std::cin >> choice;

    std::string logPath;
    if (choice == 2) {
        std::cout << "Enter log file path: ";
        std::cin >> logPath;
    }

    std::thread traffic([&]() {
        if (choice == 1)
            runSimulation(detector);
        else
            runFromLogFile(detector, logPath);
    });

    showDashboard(detector, running);
    traffic.join();
    return 0;
}
