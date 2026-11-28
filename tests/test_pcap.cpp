#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <memory>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include <pcap.h>

#include <nlohmann/json.hpp>

#include "newa/alert/alert_manager.hpp"
#include "newa/app/pipeline.hpp"
#include "newa/baseline/baseline.hpp"
#include "newa/core/bytes.hpp"
#include "newa/core/types.hpp"
#include "newa/parse/frame.hpp"

namespace newa {
namespace {

using json = nlohmann::json;

std::string fixture_path(const std::string& name) {
  return std::string(NEWA_TEST_FIXTURE_DIR) + "/" + name;
}

struct CapturedPacket {
  std::uint64_t timestamp_us = 0;
  std::vector<std::uint8_t> bytes;
};

std::vector<CapturedPacket> read_capture(const std::string& path) {
  std::vector<CapturedPacket> packets;
  char error_buffer[PCAP_ERRBUF_SIZE]{};
  pcap_t* handle = pcap_open_offline(path.c_str(), error_buffer);
  if (handle == nullptr) {
    ADD_FAILURE() << "cannot open fixture capture: " << error_buffer;
    return packets;
  }
  struct HandleGuard {
    pcap_t* handle;
    ~HandleGuard() { pcap_close(handle); }
  } guard{handle};
  EXPECT_EQ(pcap_datalink(handle), 127) << "fixture must use radiotap link type";

  pcap_pkthdr* header = nullptr;
  const u_char* data = nullptr;
  while (pcap_next_ex(handle, &header, &data) == 1) {
    if (header == nullptr || data == nullptr) {
      continue;
    }
    CapturedPacket packet;
    packet.timestamp_us = static_cast<std::uint64_t>(header->ts.tv_sec) * 1000000ULL +
                          static_cast<std::uint64_t>(header->ts.tv_usec);
    packet.bytes.assign(data, data + header->caplen);
    packets.push_back(std::move(packet));
  }
  return packets;
}

Frame parse_fixture_packet(const CapturedPacket& packet, const std::string& path) {
  CaptureMeta meta;
  meta.timestamp_us = packet.timestamp_us;
  meta.interface_name = path;
  Frame frame;
  std::string error;
  EXPECT_TRUE(parse_frame(ByteView(packet.bytes), meta, frame, &error)) << error;
  return frame;
}

json read_golden(const std::string& name) {
  std::ifstream input(fixture_path(name), std::ios::binary);
  if (!input) {
    ADD_FAILURE() << "cannot open golden fixture " << name;
    return json::array();
  }
  json value;
  input >> value;
  return value;
}

void write_golden_if_requested(const std::string& name, const json& value) {
  const char* update = std::getenv("NEWA_UPDATE_GOLDEN");
  if (update == nullptr || std::string(update) != "1") {
    return;
  }
  std::ofstream output(fixture_path(name), std::ios::binary | std::ios::trunc);
  if (output) {
    output << value.dump(2) << '\n';
  }
}

class CollectSink final : public AlertSink {
 public:
  explicit CollectSink(std::vector<Alert>& collected) : collected_(collected) {}
  void on_alert(const Alert& alert) override { collected_.push_back(alert); }

 private:
  std::vector<Alert>& collected_;
};

TEST(PcapFixtureTest, ParsesEveryFrameExactlyAsGolden) {
  const std::string path = fixture_path("sample.pcap");
  const std::vector<CapturedPacket> packets = read_capture(path);
  ASSERT_EQ(packets.size(), 67U);

  json actual = json::array();
  for (std::size_t i = 0; i < packets.size(); ++i) {
    const Frame frame = parse_fixture_packet(packets[i], path);
    actual.push_back(json{{"index", i},
                          {"kind", std::string(to_string(frame.kind))},
                          {"bssid", to_string(frame.dot11.address2)},
                          {"ssid", frame.ssid()},
                          {"sequence", frame.dot11.sequence},
                          {"rssi_dbm", frame.rssi_dbm},
                          {"frequency_mhz", frame.channel_frequency_mhz},
                          {"security", std::string(to_string(frame.ies.security.mode))},
                          {"has_ies", frame.has_ies}});
  }

  write_golden_if_requested("frames.json", actual);
  EXPECT_EQ(actual, read_golden("frames.json"));
}

TEST(PcapFixtureTest, ReplayMatchesGoldenAlerts) {
  const std::string path = fixture_path("sample.pcap");
  const std::vector<CapturedPacket> packets = read_capture(path);
  ASSERT_FALSE(packets.empty());

  Baseline baseline;
  std::string error;
  ASSERT_TRUE(Baseline::load(fixture_path("baseline.json"), baseline, &error)) << error;

  Pipeline pipeline(std::move(baseline), DetectorConfig{}, AlertPolicy{},
                    "fixture-salt");
  std::vector<Alert> alerts;
  pipeline.alerts().add_sink(std::make_shared<CollectSink>(alerts));

  for (const CapturedPacket& packet : packets) {
    const Frame frame = parse_fixture_packet(packet, path);
    const std::uint64_t now_ms = packet.timestamp_us / 1000U;
    pipeline.process(frame, now_ms);
    pipeline.tick(now_ms);
  }

  json actual = json::array();
  std::set<std::string> rules;
  for (const Alert& alert : alerts) {
    // Phase 2A: client addresses are salted pseudonyms by default; BSSIDs stay
    // readable, trust is scored and evidence is empty when no ring is enabled.
    EXPECT_GE(alert.trust_score, 0);
    if (!alert.dst.empty() && alert.dst != "ff:ff:ff:ff:ff:ff") {
      EXPECT_NE(alert.dst.find("client-"), std::string::npos);
    }
    actual.push_back(alert.to_json());
    rules.insert(alert.rule);
  }

  write_golden_if_requested("alerts.json", actual);
  EXPECT_EQ(actual, read_golden("alerts.json"));
  EXPECT_EQ(rules.size(), 13U) << "the fixture must exercise every Phase 1 rule";
  EXPECT_EQ(pipeline.alerts().counters().emitted, alerts.size());
}

}  // namespace
}  // namespace newa
