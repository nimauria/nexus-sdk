// Canonical JSON parity with typescript/tuf/src/canonical.ts.
#include "support.hpp"

using namespace nexus;
using nlohmann::json;

TEST_CASE(canonical_matches_typescript_cases) {
  const auto cases = test::fixture_json("canonical/cases.json");
  CHECK(cases.at("cases").size() >= 8);
  for (const auto &c : cases.at("cases")) {
    const auto input = json::parse(c.at("input").get<std::string>());
    const auto expected = c.at("canonical").get<std::string>();
    const auto actual = canonicalize(input);
    if (actual != expected)
      test::fail(__FILE__, __LINE__,
                 "canonical case " + c.at("name").get<std::string>() + test::describe(actual, expected));
    ++test::check_count();
  }
}

TEST_CASE(canonical_rejects_what_typescript_rejects) {
  const auto cases = test::fixture_json("canonical/cases.json");
  for (const auto &c : cases.at("errors")) {
    const auto input = json::parse(c.at("input").get<std::string>());
    CHECK_ERROR_CTX(ErrorCode::malformed, c.at("name").get<std::string>(), canonicalize(input));
  }
}

TEST_CASE(canonical_is_stricter_for_float_literals) {
  const auto cases = test::fixture_json("canonical/cases.json");
  for (const auto &c : cases.at("cppStricter")) {
    const auto input = json::parse(c.at("input").get<std::string>());
    CHECK_ERROR_CTX(ErrorCode::malformed, c.at("name").get<std::string>(), canonicalize(input));
  }
}

TEST_CASE(canonical_reproduces_published_metadata_bytes) {
  // Every metadata file is published as canonical JSON of its envelope, so
  // re-encoding the parsed document must reproduce the exact file bytes.
  for (const auto &entry : std::filesystem::directory_iterator(test::fixtures() / "repo")) {
    const auto bytes = test::read_bytes(entry.path());
    CHECK_EQ(canonicalize(json::parse(bytes)), bytes);
  }
}

TEST_CASE(key_ids_match_typescript) {
  const auto root = json::parse(test::fixture("repo/2.root.json")).at("signed");
  std::vector<std::string> expected;
  for (const auto &id : test::manifest().at("expected").at("rootKeyIdsV2"))
    expected.push_back(id.get<std::string>());
  std::sort(expected.begin(), expected.end());
  std::vector<std::string> listed;
  for (const auto &id : root.at("roles").at("root").at("keyids"))
    listed.push_back(id.get<std::string>());
  CHECK_EQ(listed.size(), expected.size());
  CHECK(listed == expected);
  for (auto it = root.at("keys").begin(); it != root.at("keys").end(); ++it) {
    CHECK_EQ(key_id(it.value()), it.key());
    const auto key = parse_public_key(it.value());
    CHECK(key.has_value());
    CHECK_EQ(key->keyid, it.key());
  }
}

TEST_CASE(canonical_unit_rules) {
  CHECK_EQ(canonicalize(json::parse(R"({"b":[1,{"d":true,"c":null}],"a":"x"})")),
           std::string(R"({"a":"x","b":[1,{"c":null,"d":true}]})"));
  CHECK_EQ(canonicalize(json("tab\tquote\"slash\\")), std::string("\"tab\tquote\\\"slash\\\\\""));
  CHECK_EQ(canonicalize(json(-9007199254740991LL)), std::string("-9007199254740991"));
  CHECK_ERROR(ErrorCode::malformed, canonicalize(json(9007199254740992ULL)));
  CHECK_ERROR(ErrorCode::malformed, canonicalize(json(-9007199254740992LL)));
  CHECK_ERROR(ErrorCode::malformed, canonicalize(json(0.5)));
  CHECK_ERROR(ErrorCode::malformed, canonicalize(json::parse("{\"\\u007f\":1}")));
}
