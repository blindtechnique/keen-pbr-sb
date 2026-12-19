#pragma once

#include <optional>
#include <string>
#include <vector>

namespace keen_pbr3 {

// Preserve the positional argument for old IPKs. From 1.5.3 preinst
// consults PKG_UPGRADE instead; postinst consumes the resulting marker.
std::optional<std::string> nfqws_preinst_upgrade(const std::vector<std::string>& argv);

// Exact additional leaves named by known Entware nfqws2 maintainer scripts.
// Merge these into the observed old/target capture union before any script
// runs. The usual binary, init script and package data paths remain separate.
// Existing capture bounds and no-follow rules apply; this does not scan paths
// or authorize directory cleanup. It is not an inventory of arbitrary future
// package scripts, runtime files, or user-configured script effects.
std::vector<std::string> nfqws_known_script_effect_paths();

} // namespace keen_pbr3
