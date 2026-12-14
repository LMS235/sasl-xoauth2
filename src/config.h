/*
 * Copyright 2020 Google LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef SASL_XOAUTH2_CONFIG_H
#define SASL_XOAUTH2_CONFIG_H

#include <json/json.h>

#include <string>

namespace sasl_xoauth2 {

// OAuth 2 grant types supported for obtaining access tokens.
constexpr char kGrantTypeRefreshToken[] = "refresh_token";
constexpr char kGrantTypeClientCredentials[] = "client_credentials";

// Access tokens from Google and Microsoft live about an hour; a refresh window
// close to that would request a new token for every connection.
constexpr int kMaxRefreshWindow = 1800;  // seconds

// Parses a decimal integer, accepting nothing else (no trailing characters,
// no overflow). Returns false if |in| is not such a number.
bool ParseInteger(const std::string &in, long long *out);

class Config {
 public:
  static void EnableLoggingToStderr();

  static int Init(std::string path = "");
  // Tests only: replaces the configuration, if any (not thread-safe).
  static int InitForTesting(const Json::Value &root);

  static Config *Get();

  const std::string &client_id() const { return client_id_; }
  const std::string &client_secret() const { return client_secret_; }
  bool always_log_to_syslog() const { return always_log_to_syslog_; }
  bool log_to_syslog_on_failure() const { return log_to_syslog_on_failure_; }
  bool log_full_trace_on_failure() const { return log_full_trace_on_failure_; }
  const std::string &token_endpoint() const { return token_endpoint_; }
  const std::string &proxy() const { return proxy_; }
  const std::string &ca_bundle_file() const { return ca_bundle_file_; }
  const std::string &ca_certs_dir() const { return ca_certs_dir_; }
  int refresh_window() const { return refresh_window_; }
  const std::string &grant_type() const { return grant_type_; }
  const std::string &scope() const { return scope_; }
  const std::string &client_certificate_file() const {
    return client_certificate_file_;
  }
  const std::string &client_private_key_file() const {
    return client_private_key_file_;
  }

  static bool IsValidGrantType(const std::string &grant_type);
  static bool IsValidRefreshWindow(int refresh_window);

 private:
  Config() = default;

  int Init(const Json::Value &root);

  std::string client_id_;
  std::string client_secret_;
  bool always_log_to_syslog_ = false;
  bool log_to_syslog_on_failure_ = true;
  bool log_full_trace_on_failure_ = false;
  std::string token_endpoint_ = "https://accounts.google.com/o/oauth2/token";
  std::string proxy_ = "";
  std::string ca_bundle_file_ = "";
  std::string ca_certs_dir_ = "";
  // Refresh this many seconds before the access token expires, so that a token
  // never runs out while a message is being submitted (Microsoft rejects
  // tokens that are about to expire).
  int refresh_window_ = 300;  // seconds
  std::string grant_type_ = kGrantTypeRefreshToken;
  std::string scope_ = "";
  // Authenticate with a certificate (client assertion) instead of
  // client_secret. The key file defaults to the certificate file.
  std::string client_certificate_file_ = "";
  std::string client_private_key_file_ = "";
};

}  // namespace sasl_xoauth2

#endif  // SASL_XOAUTH2_CONFIG_H
