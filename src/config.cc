// Copyright 2020 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include "config.h"

#include <errno.h>
#include <limits.h>
#include <sasl/sasl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>

#include <algorithm>
#include <cctype>
#include <fstream>
#include <memory>
#include <sstream>

namespace sasl_xoauth2 {

namespace {

constexpr char kConfigFilePath[] = CONFIG_FILE_FULL_PATH;

bool s_log_to_stderr = false;
Config *s_config = nullptr;

void Log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

void Log(const char *fmt, ...) {
  va_list args;
  va_start(args, fmt);

  if (s_log_to_stderr)
    vfprintf(stderr, fmt, args);
  else
    vsyslog(LOG_WARNING, fmt, args);

  va_end(args);
}

template <typename T>
int Transform(const std::string &in, T *out) {
  Log("sasl-xoauth2: Unknown value type.\n");
  return SASL_FAIL;
}

template <>
int Transform(const std::string &in, bool *out) {
  std::string lower = in;
  std::transform(lower.begin(), lower.end(), lower.begin(),
                 [](unsigned char c) { return std::tolower(c); });
  if (lower == "yes" || lower == "true") {
    *out = true;
    return SASL_OK;
  }
  if (lower == "no" || lower == "false") {
    *out = false;
    return SASL_OK;
  }
  Log("sasl-xoauth2: Invalid value '%s'. Need either 'yes'/'true' or "
      "'no'/'false'.\n",
      in.c_str());
  return SASL_FAIL;
}

template <>
int Transform(const std::string &in, std::string *out) {
  *out = in;
  return SASL_OK;
}

template <>
int Transform(const std::string &in, int *out) {
  long long value = 0;
  if (!ParseInteger(in, &value) || value < INT_MIN || value > INT_MAX) {
    Log("sasl-xoauth2: Invalid integer value '%s'.\n", in.c_str());
    return SASL_FAIL;
  }
  *out = static_cast<int>(value);
  return SASL_OK;
}

template <typename T>
int Fetch(const Json::Value &root, const std::string &name, bool optional,
          T *out) {
  if (!root.isMember(name)) {
    if (optional) return SASL_OK;
    Log("sasl-xoauth2: Missing required value: %s\n", name.c_str());
    return SASL_FAIL;
  }
  return Transform(root[name].asString(), out);
}

}  // namespace

bool ParseInteger(const std::string &in, long long *out) {
  if (in.empty()) return false;
  size_t i = (in[0] == '-') ? 1 : 0;
  if (i == in.size()) return false;
  for (; i < in.size(); ++i) {
    if (in[i] < '0' || in[i] > '9') return false;
  }
  errno = 0;
  char *end = nullptr;
  const long long value = strtoll(in.c_str(), &end, 10);
  if (errno == ERANGE || *end != '\0') return false;
  *out = value;
  return true;
}

void Config::EnableLoggingToStderr() { s_log_to_stderr = true; }

int Config::Init(std::string path) {
  // Fail silently if we've already been initialized (via InitForTesting, say).
  if (s_config) return SASL_OK;

  if (path.empty()) {
    path = kConfigFilePath;
  }

  try {
    std::ifstream f(path);
    if (!f.good()) {
      Log("sasl-xoauth2: Unable to open config file %s: %s\n", path.c_str(),
          strerror(errno));
      return SASL_FAIL;
    }

    Json::Value root;
    f >> root;
    // Only a fully valid config counts as initialized.
    std::unique_ptr<Config> config(new Config());
    const int err = config->Init(root);
    if (err == SASL_OK) s_config = config.release();
    return err;

  } catch (const std::exception &e) {
    Log("sasl-xoauth2: Exception during init: %s\n", e.what());
    return SASL_FAIL;
  }
}

int Config::InitForTesting(const Json::Value &root) {
  // Replaces an existing configuration, so that tests can try several.
  std::unique_ptr<Config> config(new Config());
  const int err = config->Init(root);
  if (err == SASL_OK) {
    delete s_config;
    s_config = config.release();
  }
  return err;
}

Config *Config::Get() {
  if (!s_config) {
    // Never terminate the host process (e.g. Postfix) from inside a plugin.
    // Defaults lack a client ID, so token requests fail cleanly instead.
    Log("sasl-xoauth2: Attempt to fetch before calling Init()!\n");
    static Config s_fallback;
    return &s_fallback;
  }
  return s_config;
}

/* static */ bool Config::IsValidRefreshWindow(int refresh_window) {
  return refresh_window >= 0 && refresh_window <= kMaxRefreshWindow;
}

/* static */ bool Config::IsValidGrantType(const std::string &grant_type) {
  return grant_type == kGrantTypeRefreshToken ||
         grant_type == kGrantTypeClientCredentials;
}

int Config::Init(const Json::Value &root) {
  try {
    int err;

    err = Fetch(root, "client_id", false, &client_id_);
    if (err != SASL_OK) return err;

    // Optional: public clients have none, and certificates replace it.
    err = Fetch(root, "client_secret", true, &client_secret_);
    if (err != SASL_OK) return err;

    err = Fetch(root, "always_log_to_syslog", true,
                &always_log_to_syslog_);
    if (err != SASL_OK) return err;

    err = Fetch(root, "log_to_syslog_on_failure", true,
                &log_to_syslog_on_failure_);
    if (err != SASL_OK) return err;

    err = Fetch(root, "log_full_trace_on_failure", true,
                &log_full_trace_on_failure_);
    if (err != SASL_OK) return err;

    err = Fetch(root, "token_endpoint", true, &token_endpoint_);
    if (err != SASL_OK) return err;

    err = Fetch(root, "refresh_window", true, &refresh_window_);
    if (err != SASL_OK) return err;
    if (!IsValidRefreshWindow(refresh_window_)) {
      Log("sasl-xoauth2: refresh_window must be between 0 and %d seconds.\n",
          kMaxRefreshWindow);
      return SASL_FAIL;
    }

    err = Fetch(root, "proxy", true, &proxy_);
    if (err != SASL_OK) return err;

    err = Fetch(root, "ca_bundle_file", true, &ca_bundle_file_);
    if (err != SASL_OK) return err;

    err = Fetch(root, "ca_certs_dir", true, &ca_certs_dir_);
    if (err != SASL_OK) return err;

    err = Fetch(root, "grant_type", true, &grant_type_);
    if (err != SASL_OK) return err;
    if (!IsValidGrantType(grant_type_)) {
      Log("sasl-xoauth2: Invalid grant_type '%s'. Need either '%s' or '%s'.\n",
          grant_type_.c_str(), kGrantTypeRefreshToken,
          kGrantTypeClientCredentials);
      return SASL_FAIL;
    }

    err = Fetch(root, "scope", true, &scope_);
    if (err != SASL_OK) return err;

    err =
        Fetch(root, "client_certificate_file", true, &client_certificate_file_);
    if (err != SASL_OK) return err;

    err =
        Fetch(root, "client_private_key_file", true, &client_private_key_file_);
    if (err != SASL_OK) return err;
    if (grant_type_ == kGrantTypeClientCredentials && scope_.empty()) {
      // Not fatal: the scope may instead be set in each token file.
      Log("sasl-xoauth2: grant_type '%s' needs a scope; set it here or in "
          "each token file.\n",
          kGrantTypeClientCredentials);
    }

    return SASL_OK;

  } catch (const std::exception &e) {
    Log("sasl-xoauth2: Exception during init: %s\n", e.what());
    return SASL_FAIL;
  }
}

}  // namespace sasl_xoauth2
