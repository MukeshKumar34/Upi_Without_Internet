#include <winsock2.h>
#include <ws2tcpip.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

struct Account {
    std::string vpa;
    std::string holderName;
    double balance;
};

struct Packet {
    std::string id;
    std::string ciphertext;
    int ttl;
};

struct Device {
    std::string id;
    bool hasInternet;
    std::unordered_map<std::string, Packet> packets;
};

struct Transaction {
    int id;
    std::string packetHash;
    std::string senderVpa;
    std::string receiverVpa;
    double amount;
    std::string bridgeNodeId;
    int hopCount;
    std::string status;
    std::string settledAt;
};

std::map<std::string, Account> accounts;
std::map<std::string, Device> devices;
std::unordered_set<std::string> idempotencyCache;
std::vector<Transaction> transactions;
int nextTransactionId = 1;

std::string trim(const std::string& value) {
    size_t begin = value.find_first_not_of(" \t\r\n");
    if (begin == std::string::npos) return "";
    size_t end = value.find_last_not_of(" \t\r\n");
    return value.substr(begin, end - begin + 1);
}

std::string jsonString(const std::string& value) {
    std::ostringstream out;
    out << '"';
    for (unsigned char ch : value) {
        switch (ch) {
            case '"': out << "\\\""; break;
            case '\\': out << "\\\\"; break;
            case '\b': out << "\\b"; break;
            case '\f': out << "\\f"; break;
            case '\n': out << "\\n"; break;
            case '\r': out << "\\r"; break;
            case '\t': out << "\\t"; break;
            default:
                if (ch < 32) out << "\\u" << std::hex << std::setw(4) << std::setfill('0') << static_cast<int>(ch) << std::dec;
                else out << ch;
        }
    }
    out << '"';
    return out.str();
}

std::string jsonValue(const std::string& body, const std::string& key) {
    std::string needle = "\"" + key + "\"";
    size_t pos = body.find(needle);
    if (pos == std::string::npos) return "";
    pos = body.find(':', pos + needle.size());
    if (pos == std::string::npos) return "";
    pos++;
    while (pos < body.size() && isspace(static_cast<unsigned char>(body[pos]))) pos++;
    if (pos >= body.size()) return "";
    if (body[pos] == '"') {
        pos++;
        size_t end = body.find('"', pos);
        if (end == std::string::npos) return "";
        return body.substr(pos, end - pos);
    }
    size_t end = pos;
    while (end < body.size() && body[end] != ',' && body[end] != '}') end++;
    return trim(body.substr(pos, end - pos));
}

std::string packetHash(const std::string& ciphertext) {
    std::uint64_t h1 = 1469598103934665603ULL;
    std::uint64_t h2 = 1099511628211ULL;
    for (unsigned char ch : ciphertext) {
        h1 = (h1 ^ ch) * h2;
        h2 = (h2 ^ (ch + 1)) * 0x100000001b3ULL;
    }
    std::ostringstream out;
    out << std::hex << std::setw(16) << std::setfill('0') << h1
        << std::setw(16) << std::setfill('0') << h2;
    return out.str();
}

std::string makePacketId() {
    static std::uint64_t counter = 0;
    auto now = std::chrono::steady_clock::now().time_since_epoch().count();
    std::ostringstream out;
    out << "pkt-" << std::hex << now << "-" << ++counter;
    return out.str();
}

std::string fixedBalance(double value) {
    std::ostringstream out;
    out << std::fixed << std::setprecision(2) << value;
    return out.str();
}

void seedState() {
    accounts["alice@demo"] = {"alice@demo", "Alice", 5000.00};
    accounts["bob@demo"] = {"bob@demo", "Bob", 1000.00};
    accounts["carol@demo"] = {"carol@demo", "Carol", 2500.00};
    accounts["dave@demo"] = {"dave@demo", "Dave", 500.00};

    devices["phone-alice"] = {"phone-alice", false, {}};
    devices["phone-stranger1"] = {"phone-stranger1", false, {}};
    devices["phone-stranger2"] = {"phone-stranger2", false, {}};
    devices["phone-stranger3"] = {"phone-stranger3", false, {}};
    devices["phone-bridge"] = {"phone-bridge", true, {}};
}

std::string currentTimestamp() {
    auto now = std::chrono::system_clock::now();
    std::time_t time = std::chrono::system_clock::to_time_t(now);
    std::tm tmValue{};
#ifdef _WIN32
    tmValue = *std::gmtime(&time);
#else
    gmtime_r(&time, &tmValue);
#endif
    std::ostringstream out;
    out << std::put_time(&tmValue, "%Y-%m-%dT%H:%M:%SZ");
    return out.str();
}

std::string readFile(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) return "";
    std::ostringstream out;
    out << file.rdbuf();
    return out.str();
}

std::string httpResponse(const std::string& contentType, const std::string& body,
                         const std::string& status = "200 OK") {
    std::ostringstream out;
    out << "HTTP/1.1 " << status << "\r\n"
        << "Content-Type: " << contentType << "\r\n"
        << "Content-Length: " << body.size() << "\r\n"
        << "Connection: close\r\n"
        << "Access-Control-Allow-Origin: *\r\n\r\n"
        << body;
    return out.str();
}

std::string meshStateJson() {
    std::ostringstream out;
    out << "{\"devices\":[";
    bool firstDevice = true;
    for (auto& entry : devices) {
        Device& device = entry.second;
        if (!firstDevice) out << ",";
        firstDevice = false;
        out << "{\"deviceId\":" << jsonString(device.id)
            << ",\"hasInternet\":" << (device.hasInternet ? "true" : "false")
            << ",\"packetCount\":" << device.packets.size()
            << ",\"packetIds\":[";
        bool firstPacket = true;
        for (auto& packetEntry : device.packets) {
            if (!firstPacket) out << ",";
            firstPacket = false;
            out << jsonString(packetEntry.second.id.substr(0, 8));
        }
        out << "]}";
    }
    out << "],\"idempotencyCacheSize\":" << idempotencyCache.size() << "}";
    return out.str();
}

std::string accountsJson() {
    std::ostringstream out;
    out << "[";
    bool first = true;
    for (auto& entry : accounts) {
        if (!first) out << ",";
        first = false;
        out << "{\"vpa\":" << jsonString(entry.second.vpa)
            << ",\"holderName\":" << jsonString(entry.second.holderName)
            << ",\"balance\":" << jsonString(fixedBalance(entry.second.balance)) << "}";
    }
    out << "]";
    return out.str();
}

std::string transactionsJson() {
    std::ostringstream out;
    out << "[";
    int count = 0;
    for (auto it = transactions.rbegin(); it != transactions.rend() && count < 20; ++it, ++count) {
        if (count > 0) out << ",";
        out << "{\"id\":" << it->id
            << ",\"senderVpa\":" << jsonString(it->senderVpa)
            << ",\"receiverVpa\":" << jsonString(it->receiverVpa)
            << ",\"amount\":" << jsonString(fixedBalance(it->amount))
            << ",\"status\":" << jsonString(it->status)
            << ",\"bridgeNodeId\":" << jsonString(it->bridgeNodeId)
            << ",\"hopCount\":" << it->hopCount
            << ",\"settledAt\":" << jsonString(it->settledAt) << "}";
    }
    out << "]";
    return out.str();
}

std::string ingestPacket(const std::string& ciphertext,
                         const std::string& bridgeNodeId,
                         int hopCount,
                         const std::string& senderVpa,
                         const std::string& receiverVpa,
                         double amount) {
    std::string hash = packetHash(ciphertext);
    if (!idempotencyCache.insert(hash).second) {
        return "{\"outcome\":\"DUPLICATE_DROPPED\",\"packetHash\":" + jsonString(hash) +
               ",\"reason\":\"\",\"transactionId\":null}";
    }
    if (ciphertext.size() < 16 || ciphertext.substr(0, 10) != "UPIMESH-C+") {
        return "{\"outcome\":\"INVALID\",\"packetHash\":" + jsonString(hash) +
               ",\"reason\":\"decryption_failed\",\"transactionId\":null}";
    }

    std::string status = "SETTLED";
    int transactionId = nextTransactionId++;
    auto sender = accounts.find(senderVpa);
    auto receiver = accounts.find(receiverVpa);
    if (sender == accounts.end() || receiver == accounts.end()) {
        status = "REJECTED";
    } else if (amount <= 0) {
        status = "REJECTED";
    } else if (sender->second.balance < amount) {
        status = "REJECTED";
    } else {
        sender->second.balance -= amount;
        receiver->second.balance += amount;
    }
    transactions.push_back({transactionId, hash, senderVpa, receiverVpa, amount,
                            bridgeNodeId, hopCount, status, currentTimestamp()});

    std::string reason = status == "SETTLED" ? "" : "insufficient_balance";
    std::string outcome = status == "SETTLED" ? "SETTLED" : "INVALID";
    return "{\"outcome\":" + jsonString(outcome) + ",\"packetHash\":" + jsonString(hash) +
           ",\"reason\":" + jsonString(reason) + ",\"transactionId\":" +
           std::to_string(transactionId) + "}";
}

std::string handleRequest(const std::string& request) {
    size_t lineEnd = request.find("\r\n");
    std::string requestLine = lineEnd == std::string::npos ? request : request.substr(0, lineEnd);
    std::istringstream line(requestLine);
    std::string method, target;
    line >> method >> target;
    size_t query = target.find('?');
    if (query != std::string::npos) target = target.substr(0, query);

    size_t bodyPos = request.find("\r\n\r\n");
    std::string body = bodyPos == std::string::npos ? "" : request.substr(bodyPos + 4);

    if (method == "GET" && target == "/") {
        std::string dashboard = readFile("../src/main/resources/templates/dashboard.html");
        if (dashboard.empty()) dashboard = readFile("..\\src\\main\\resources\\templates\\dashboard.html");
        return httpResponse("text/html; charset=UTF-8", dashboard);
    }
    if (method == "GET" && target == "/api/server-key") {
        return httpResponse("application/json",
            "{\"publicKey\":\"demo-public-key\",\"algorithm\":\"C++ demo key\",\"hybridScheme\":\"demo ciphertext\"}");
    }
    if (method == "GET" && target == "/api/mesh/state") {
        return httpResponse("application/json", meshStateJson());
    }
    if (method == "GET" && target == "/api/accounts") {
        return httpResponse("application/json", accountsJson());
    }
    if (method == "GET" && target == "/api/transactions") {
        return httpResponse("application/json", transactionsJson());
    }
    if (method == "POST" && target == "/api/demo/send") {
        std::string sender = jsonValue(body, "senderVpa");
        std::string receiver = jsonValue(body, "receiverVpa");
        std::string amountText = jsonValue(body, "amount");
        std::string pin = jsonValue(body, "pin");
        std::string ttlText = jsonValue(body, "ttl");
        std::string startDevice = jsonValue(body, "startDevice");
        if (startDevice.empty()) startDevice = "phone-alice";
        int ttl = ttlText.empty() ? 5 : std::stoi(ttlText);
        double amount = amountText.empty() ? 0 : std::stod(amountText);

        if (devices.find(startDevice) == devices.end()) {
            return httpResponse("application/json", "{\"error\":\"Unknown device\"}", "400 Bad Request");
        }
        std::string id = makePacketId();
        std::string ciphertext = "UPIMESH-C+" + id + "|" + sender + "|" + receiver + "|" +
                                 fixedBalance(amount) + "|" + pin;
        devices[startDevice].packets[id] = {id, ciphertext, ttl};
        std::string preview = ciphertext.substr(0, std::min<size_t>(64, ciphertext.size())) + "...";
        std::string response = "{\"packetId\":" + jsonString(id) +
                               ",\"ciphertextPreview\":" + jsonString(preview) +
                               ",\"ttl\":" + std::to_string(ttl) +
                               ",\"injectedAt\":" + jsonString(startDevice) + "}";
        return httpResponse("application/json", response);
    }
    if (method == "POST" && target == "/api/mesh/gossip") {
        int transfers = 0;
        std::map<std::string, std::unordered_map<std::string, Packet>> snapshot;
        for (auto& entry : devices) snapshot[entry.first] = entry.second.packets;
        for (auto& sourceEntry : devices) {
            for (auto& packetEntry : snapshot[sourceEntry.first]) {
                Packet packet = packetEntry.second;
                if (packet.ttl <= 0) continue;
                for (auto& targetEntry : devices) {
                    if (sourceEntry.first == targetEntry.first) continue;
                    if (targetEntry.second.packets.count(packet.id)) continue;
                    Packet copy = packet;
                    copy.ttl--;
                    targetEntry.second.packets[packet.id] = copy;
                    transfers++;
                }
            }
        }
        std::ostringstream counts;
        counts << "{";
        bool first = true;
        for (auto& entry : devices) {
            if (!first) counts << ",";
            first = false;
            counts << jsonString(entry.first) << ":" << entry.second.packets.size();
        }
        counts << "}";
        return httpResponse("application/json",
            "{\"transfers\":" + std::to_string(transfers) +
            ",\"deviceCounts\":" + counts.str() + "}");
    }
    if (method == "POST" && target == "/api/mesh/flush") {
        std::ostringstream results;
        results << "{\"uploadsAttempted\":";
        int uploads = 0;
        results << "0,\"results\":[]}";
        std::vector<std::pair<std::string, Packet>> uploadsToProcess;
        for (auto& entry : devices) {
            if (!entry.second.hasInternet) continue;
            for (auto& packetEntry : entry.second.packets) {
                uploadsToProcess.push_back({entry.first, packetEntry.second});
            }
        }
        std::ostringstream finalResults;
        finalResults << "[";
        bool first = true;
        for (auto& upload : uploadsToProcess) {
            std::string data = upload.second.ciphertext;
            size_t senderPos = data.find('|');
            size_t receiverPos = data.find('|', senderPos + 1);
            size_t amountPos = data.find('|', receiverPos + 1);
            std::string sender = data.substr(senderPos + 1, receiverPos - senderPos - 1);
            std::string receiver = data.substr(receiverPos + 1, amountPos - receiverPos - 1);
            std::string amountText = data.substr(amountPos + 1);
            amountText = amountText.substr(0, amountText.find('|'));
            double amount = amountText.empty() ? 0 : std::stod(amountText);
            std::string ingest = ingestPacket(upload.second.ciphertext, upload.first,
                                              5 - upload.second.ttl, sender, receiver, amount);
            std::string outcome = jsonValue(ingest, "outcome");
            std::string reason = jsonValue(ingest, "reason");
            if (!first) finalResults << ",";
            first = false;
            finalResults << "{\"bridgeNode\":" << jsonString(upload.first)
                         << ",\"packetId\":" << jsonString(upload.second.id.substr(0, 8))
                         << ",\"outcome\":" << jsonString(outcome)
                         << ",\"reason\":" << jsonString(reason)
                         << ",\"transactionId\":-1}";
        }
        finalResults << "]";
        std::ostringstream response;
        response << "{\"uploadsAttempted\":" << uploadsToProcess.size()
                 << ",\"results\":" << finalResults.str() << "}";
        return httpResponse("application/json", response.str());
    }
    if (method == "POST" && target == "/api/mesh/reset") {
        for (auto& entry : devices) entry.second.packets.clear();
        idempotencyCache.clear();
        return httpResponse("application/json",
            "{\"status\":\"mesh and idempotency cache cleared\"}");
    }

    return httpResponse("application/json", "{\"error\":\"Not found\"}", "404 Not Found");
}

void handleClient(SOCKET clientSocket) {
    char buffer[16384];
    std::string request;
    int received = 0;
    do {
        received = recv(clientSocket, buffer, sizeof(buffer) - 1, 0);
        if (received > 0) {
            buffer[received] = '\0';
            request += buffer;
            if (request.find("\r\n\r\n") != std::string::npos &&
                request.find("Content-Length:", request.find("\r\n\r\n")) == std::string::npos) {
                break;
            }
        }
    } while (received > 0);

    if (!request.empty()) {
        std::string response = handleRequest(request);
        send(clientSocket, response.data(), static_cast<int>(response.size()), 0);
    }
    closesocket(clientSocket);
}

int main(int argc, char** argv) {
    int port = 8080;
    if (argc > 1) port = std::stoi(argv[1]);
    seedState();

    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        std::cerr << "WSAStartup failed\n";
        return 1;
    }

    SOCKET serverSocket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (serverSocket == INVALID_SOCKET) {
        std::cerr << "Socket creation failed\n";
        WSACleanup();
        return 1;
    }

    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_ANY);
    address.sin_port = htons(static_cast<u_short>(port));

    if (bind(serverSocket, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == SOCKET_ERROR) {
        std::cerr << "Port " << port << " is already in use or cannot be bound\n";
        closesocket(serverSocket);
        WSACleanup();
        return 1;
    }
    if (listen(serverSocket, SOMAXCONN) == SOCKET_ERROR) {
        std::cerr << "Listen failed\n";
        closesocket(serverSocket);
        WSACleanup();
        return 1;
    }

    std::cout << "UPI Offline Mesh C++ server listening on port " << port << std::endl;
    while (true) {
        SOCKET clientSocket = accept(serverSocket, nullptr, nullptr);
        if (clientSocket == INVALID_SOCKET) continue;
        handleClient(clientSocket);
    }
}
