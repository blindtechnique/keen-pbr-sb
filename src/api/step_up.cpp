#include "step_up.hpp"

#include <algorithm>

namespace keen_pbr3 {

namespace {

// Trailing slashes are normalised away before comparison. httplib would not
// route "/api/nfqws/" to the "/api/nfqws" handler today, so this changes
// nothing now; it means a future router that is more forgiving cannot turn a
// spare slash into a way past the guard.
std::string_view normalised_path(std::string_view path) {
    const auto query = path.find('?');
    if (query != std::string_view::npos) path = path.substr(0, query);
    while (path.size() > 1U && path.back() == '/') {
        path.remove_suffix(1);
    }
    return path;
}

} // namespace

const std::vector<StepUpProtectedRoute>& step_up_protected_routes() {
    // Two families, exactly as the roadmap scopes them.
    //
    // Package operations, because they install or replace software on the
    // router and their failure mode is a device that no longer boots into a
    // working state:
    //   POST /api/system/update/rollback  - replaces the running component set
    //   POST /api/system/naive-component  - installs a component
    //   POST /api/nfqws action=install   - action-scoped below because this
    //                                        route also serves routine UI work
    //   POST /api/backup/restore          - replaces configuration wholesale
    //   POST /api/backup/rollback         - the same, in the other direction
    //
    // Access operations, because they change how the router itself can be
    // reached:
    //   POST /api/system/remote-access
    //   POST /api/auth/settings - rotates or replaces the authority itself
    //
    // And one that reads rather than writes:
    //   POST /api/backup - the archive carries credentials and the complete
    //   routing state, so handing it out is closer to an exfiltration than to
    //   a status query. The pre-routing handler already refuses to let it be
    //   cached for the same reason. It is a POST because the request body
    //   selects which groups to export; guarding the GET it looks like it
    //   ought to be would have protected a route that does not exist.
    //
    // The normal self-update needs the existing authenticated session, not a
    // second password. It only invokes the installed helper, which verifies
    // the signed release. The API captures a local rollback backup without
    // exporting it or accepting caller-selected software. Explicit backup
    // export and package rollback remain protected below.
    // Installing the pinned sing-box release also uses the existing session:
    // the client cannot select an arbitrary download URL, and the installer
    // still verifies the archive and staged binary before replacement.
    //
    // Also deliberately absent: /api/system/update/check and
    // /api/system/update/status report what is available and what happened.
    // Asking for a password to read them would train the operator to type it
    // without reading the prompt, which is how a step-up stops being a
    // control.
    static const std::vector<StepUpProtectedRoute> routes = {
        {"POST", "/api/system/update/rollback"},
        {"POST", "/api/system/naive-component"},
        {"POST", "/api/backup/restore"},
        {"POST", "/api/backup/rollback"},
        {"POST", "/api/auth/settings"},
        {"POST", "/api/system/remote-access"},
        {"POST", "/api/backup"},
    };
    return routes;
}

const std::vector<StepUpProtectedAction>& step_up_protected_actions() {
    // POST /api/nfqws dispatches on an "action" field. These entries are
    // enforced by ApiServer's body-handler wrapper after cpp-httplib has read
    // the bounded request body and before the nfqws handler can mutate state.
    // Pre-routing cannot enforce them because req.body does not exist there.
    static const std::vector<StepUpProtectedAction> actions = {
        {"POST", "/api/nfqws", "install"},
        {"POST", "/api/nfqws", "install_version"},
        {"POST", "/api/nfqws", "upgrade_version"},
        // Neither `upgrade` nor `capture_restore_point` is here, and the
        // second follows from the first. The owner asked for the upgrade to
        // stop prompting; that upgrade captures the component's files
        // itself, before it has even asked the feed whether there is
        // anything to install, and the capture publishes a new generation
        // and removes the others. So a step-up on `capture_restore_point`
        // guarded a replacement anyone holding the session could perform
        // through `upgrade` anyway - a control that only looks like one is
        // worse than none, because it is believed.
        //
        // What stays protected is what cannot be reached that way: the
        // first install of a component, and the restore, which chooses
        // which saved bytes become the live ones. The upgrade's own
        // rollback is not that - it restores the generation it captured
        // seconds earlier in the same request, never one the caller picks.
        {"POST", "/api/nfqws", "restore_component"},
    };
    return actions;
}

bool path_dispatches_on_action(const std::string_view path) {
    const auto candidate = normalised_path(path);
    const auto& actions = step_up_protected_actions();
    return std::any_of(
        actions.begin(), actions.end(),
        [&](const StepUpProtectedAction& entry) {
            return entry.path == candidate;
        });
}

bool requires_step_up(const std::string_view method,
                      const std::string_view path) {
    const auto candidate = normalised_path(path);
    const auto& routes = step_up_protected_routes();
    return std::any_of(
        routes.begin(), routes.end(),
        [&](const StepUpProtectedRoute& route) {
            return route.method == method && route.path == candidate;
        });
}

bool requires_step_up(const std::string_view method,
                      const std::string_view path,
                      const std::string_view action) {
    if (requires_step_up(method, path)) {
        return true;
    }
    const auto candidate = normalised_path(path);
    const auto& actions = step_up_protected_actions();
    return std::any_of(
        actions.begin(), actions.end(),
        [&](const StepUpProtectedAction& entry) {
            return entry.method == method && entry.path == candidate &&
                   entry.action == action;
        });
}

} // namespace keen_pbr3
