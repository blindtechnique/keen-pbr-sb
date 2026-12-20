#pragma once

#include "keenetic_auth.hpp"
#include <httplib.h>

namespace keen_pbr3 {

// Only called after a 401 offering x-ndw4-interactive on the pinned local endpoint.
KeeneticAuthResult verify_ndw4(httplib::Client& router, const httplib::Response& challenge,
                                const std::string& login, const std::string& password);
int retry_after_seconds(const httplib::Response& response);

} // namespace keen_pbr3
