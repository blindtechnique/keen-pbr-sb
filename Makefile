include version.mk

VERSION_RESOLVER := $(abspath build_scripts/resolve-version.sh)
KEEN_PBR_RELEASE := $(shell bash $(VERSION_RESOLVER) release "$(CURDIR)")
override KEEN_PBR_COMMIT_RESOLVED := $(shell bash $(VERSION_RESOLVER) commit "$(CURDIR)")
ifeq ($(strip $(KEEN_PBR_COMMIT_RESOLVED)),)
  $(error Failed to resolve a valid KEEN_PBR_COMMIT)
endif
override KEEN_PBR_COMMIT := $(KEEN_PBR_COMMIT_RESOLVED)
GCC_BUILD_DIR := cmake-build-gcc
CLANG_BUILD_DIR := cmake-build-clang
BUILD_JOBS ?= $(shell nproc)
TEST_CMAKE_FLAGS ?=
BUSYBOX ?= busybox
DIST_DIR := build/dist
TRANSPORT_MANAGER_DIR := extensions/transport-manager
TRANSPORT_MANAGER_DIST_DIR := $(DIST_DIR)/transport-manager
ORVAL_VERSION := $(shell sed -n 's/.*"orval": "\([^"]*\)".*/\1/p' frontend/package.json | head -1)
KEEN_PBR_VERSION_RELEASE := $(KEEN_PBR_VERSION)-$(KEEN_PBR_RELEASE)

# Prefer an explicitly installed compiler when available; C++17 is required.
GCC_CXX ?= $(shell command -v g++-13 2>/dev/null || command -v g++-12 2>/dev/null || command -v g++ 2>/dev/null || echo g++)
CLANG_CXX ?= clang++
COMMON_CMAKE_FLAGS := -DCMAKE_EXPORT_COMPILE_COMMANDS=ON -DKEEN_PBR_RELEASE=$(KEEN_PBR_RELEASE) -DKEEN_PBR_COMMIT:STRING=$(KEEN_PBR_COMMIT)
GCC_CMAKE_FLAGS := -DCMAKE_CXX_COMPILER=$(GCC_CXX) $(COMMON_CMAKE_FLAGS)
CLANG_CMAKE_FLAGS := -DCMAKE_CXX_COMPILER=$(CLANG_CXX) $(COMMON_CMAKE_FLAGS)
CLANG_FEATURE_CMAKE_FLAGS := -DWITH_API=ON -DUSE_KEENETIC_API=ON

.PHONY: all build clean distclean setup \
        frontend-build \
        frontend-api-generate \
        transport-manager-test transport-manager-fuzz transport-manager-build \
        test test-api-operation-errors test-package-dns test-stop-update test-dns-policy \
        firewall-it-images firewall-it \
        clang-build clang-check-production clang-check clang-tidy clang-tidy-curated \
        generate generate-check \
        check-warnings check-shell check-ndmc-env check-openapi-parity \
        check-nfqws-assets \
        check-nfqws-rotator-lua \
        check-nfqws-tcp-reply-native \
        check-nfqws-autohostlist-native \
        check-nfqws-tcp-fake-kernel \
        sanitize sanitize-build sanitize-run fuzz \
        cross-setup cross-build cross-deploy \
        help

## Native build ################################################################

all: build ## Build for host (native)

setup: ## Configure CMake
	cmake -S . -B $(GCC_BUILD_DIR) $(GCC_CMAKE_FLAGS)

build: ## Compile the project
	cmake -S . -B $(GCC_BUILD_DIR) $(GCC_CMAKE_FLAGS)
	cmake --build $(GCC_BUILD_DIR)

frontend-build: ## Build frontend assets with bun
	KEEN_PBR_RELEASE_OVERRIDE="$(KEEN_PBR_RELEASE)" \
	  bash build_scripts/build-frontend.sh "$(abspath .)" "$(abspath frontend/dist)"

frontend-api-generate: ## Regenerate frontend API client using the Orval version pinned in frontend/package.json
	cd frontend && bunx --bun orval@$(ORVAL_VERSION) --config ./orval.config.ts

transport-manager-test: ## Test the transport manager companion
	cd $(TRANSPORT_MANAGER_DIR) && go test ./...
	cd $(TRANSPORT_MANAGER_DIR) && go vet ./...

transport-manager-fuzz: ## Run bounded Go parser fuzzing (separate from the C++ fuzz target)
	bash build_scripts/fuzz-transport-manager.sh

transport-manager-build: transport-manager-test ## Cross-compile transport manager for supported Keenetic architectures
	mkdir -p $(TRANSPORT_MANAGER_DIST_DIR)
	cd $(TRANSPORT_MANAGER_DIR) && CGO_ENABLED=0 GOOS=linux GOARCH=mipsle GOMIPS=softfloat \
		go build -trimpath -buildvcs=false -ldflags='-s -w' \
		-o ../../$(TRANSPORT_MANAGER_DIST_DIR)/transport-manager-mipsel ./cmd/transport-manager
	cd $(TRANSPORT_MANAGER_DIR) && CGO_ENABLED=0 GOOS=linux GOARCH=mips GOMIPS=softfloat \
		go build -trimpath -buildvcs=false -ldflags='-s -w' \
		-o ../../$(TRANSPORT_MANAGER_DIST_DIR)/transport-manager-mips ./cmd/transport-manager
	cd $(TRANSPORT_MANAGER_DIR) && CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 \
		go build -trimpath -buildvcs=false -ldflags='-s -w' \
		-o ../../$(TRANSPORT_MANAGER_DIST_DIR)/transport-manager-armv7 ./cmd/transport-manager
	cd $(TRANSPORT_MANAGER_DIR) && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
		go build -trimpath -buildvcs=false -ldflags='-s -w' \
		-o ../../$(TRANSPORT_MANAGER_DIST_DIR)/transport-manager-aarch64 ./cmd/transport-manager
	cd $(TRANSPORT_MANAGER_DIR) && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
		go build -trimpath -buildvcs=false -ldflags='-s -w' \
		-o ../../$(TRANSPORT_MANAGER_DIST_DIR)/transport-manager-x64 ./cmd/transport-manager

generate: ## Regenerate src/api/generated/api_types.hpp from docs/openapi.yaml (requires Node.js)
	bash build_scripts/generate_api_types.sh

generate-check: ## Verify backend API types match docs/openapi.yaml without modifying tracked files
	bash build_scripts/generate_api_types.sh --check

# Roadmap: «-Werror только к современной native GCC/Clang CI-сборке. Entware
# GCC 8.4 и cross-build не блокировать отличающимся набором предупреждений.»
# Базовая линия пуста, см. build_scripts/warnings-baseline.md.
check-warnings: ## Build with -Wall -Wextra -Werror (native compilers only)
	cmake -S . -B build/cmake-werror -G Ninja -DCMAKE_BUILD_TYPE=Release \
		-DWITH_API=ON -DUSE_KEENETIC_API=ON \
		-DKEEN_PBR_EXTRA_WARNINGS=ON -DKEEN_PBR_WERROR=ON
	cmake --build build/cmake-werror --parallel $(BUILD_JOBS) --target keen-pbr

check-shell: ## Parse every shipped shell script with the target BusyBox and scan for bashisms
	python3 -m unittest build_scripts.tests.test_mask_awk_for_shell_scan -v
	bash build_scripts/check-shell-busybox.sh
	BUSYBOX="$(BUSYBOX)" python3 -m unittest build_scripts.tests.test_signed_update_integration.InstallerBootstrapArchiveTest build_scripts.tests.test_signed_update_integration.InstallerBootstrapSyntaxTest -v
	BUSYBOX="$(BUSYBOX)" python3 -m unittest build_scripts.tests.test_persistent_recovery_boundary -v
	BUSYBOX="$(BUSYBOX)" python3 -m unittest build_scripts.tests.test_update_space build_scripts.tests.test_transport_upgrade_state build_scripts.tests.test_installer_first_run -v

check-ndmc-env: ## Prove the shipped installer/uninstaller run ndmc with a scrubbed LD_LIBRARY_PATH
	sh tests/package_it/run-ndmc-env-contract.sh install.sh uninstall.sh

check-openapi-parity: ## Fail when a registered API route is missing from docs/openapi.yaml
	python3 build_scripts/check-openapi-parity.py

check-nfqws-assets: ## Verify nfqws2 preset/blob invariants and their exact-waiver contract
	python3 build_scripts/check-nfqws-assets.py
	python3 -m unittest build_scripts.tests.test_check_nfqws_assets -v
	python3 -m unittest build_scripts.tests.test_nfqws_discord_profile -v
	python3 -m unittest build_scripts.tests.test_nfqws_dns_profile -v
	python3 -m unittest build_scripts.tests.test_nfqws_152 -v
	python3 -m unittest build_scripts.tests.test_nfqws_tcp_profile -v
	python3 -m unittest build_scripts.tests.test_nfqws_tcp_window -v

check-nfqws-rotator-lua: ## Check telemetry and pinned zapret2 circular semantics
	bash build_scripts/check-nfqws-rotator-lua.sh

# Explicit disposable-container acceptance; never downloads upstream or runs
# against the host/router network. See docs/NFQWS_ROTATOR_DIAGNOSTICS.ru.md.
NFQWS_NATIVE_OUTPUT ?= build/nfqws-tcp-reply-native
check-nfqws-tcp-fake-kernel: ## Check fake isolation in a disposable network-none container (NET_RAW)
	python3 build_scripts/tests/nfqws_tcp_fake_kernel.py

check-nfqws-tcp-reply-native: ## Test the TCP reply helper with a supplied official nfqws2 binary
	@test -n "$(NFQWS_UPSTREAM)" || (echo "Set NFQWS_UPSTREAM to an extracted zapret2 v1.0.5 tree"; exit 1)
	python3 build_scripts/tests/nfqws_tcp_reply_native.py --upstream "$(NFQWS_UPSTREAM)" --output "$(NFQWS_NATIVE_OUTPUT)"

NFQWS_AUTO_OUTPUT ?= build/nfqws-autohostlist-native
check-nfqws-autohostlist-native: ## Test late TCP auto detection with the supplied official nfqws2 (network-none container)
	@test -n "$(NFQWS_UPSTREAM)" || (echo "Set NFQWS_UPSTREAM to an extracted zapret2 v1.0.5 tree"; exit 1)
	python3 build_scripts/tests/nfqws_autohostlist_native.py --upstream "$(NFQWS_UPSTREAM)" --output "$(NFQWS_AUTO_OUTPUT)"

# Отдельный каталог сборки: санитайзеры не должны попасть в router/IPK binary.
sanitize: sanitize-build ## Build and run the unit suite under AddressSanitizer + UndefinedBehaviorSanitizer

sanitize-build: ## Compile the ASan/UBSan unit suite without running it
	cmake -S . -B build/cmake-sanitize -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTS=ON \
		-DWITH_API=ON -DUSE_KEENETIC_API=ON -DKEEN_PBR_SANITIZE=ON
	cmake --build build/cmake-sanitize --parallel $(BUILD_JOBS) --target keen-pbr-tests

# CI runs the same recipe in a separate step after a successful build.
sanitize sanitize-run:
	ASAN_OPTIONS=detect_leaks=1:print_stacktrace=1 \
	UBSAN_OPTIONS=print_stacktrace=1 \
		build/cmake-sanitize/tests/keen-pbr-tests

# Узкие цели существуют ровно затем, чтобы инварианты оставались проверяемыми,
# когда монолитная цель временно сломана чужой правкой. Но собирать их надо
# всегда: пока их не собирал никто, две из них молча перестали компилироваться,
# и 35 сценариев с 888 assertions не выполнялись.
# То же повторилось 16.08 с keen-pbr-native-tunnel-import-tests: цели не было
# в этом списке вовсе, она потеряла config_writer.cpp и не линковалась днями,
# унеся с собой весь набор WAL store — его тесты не собираются больше никуда.
# Инвариант: здесь обязана быть каждая цель из tests/CMakeLists.txt, кроме
# keen-pbr-firewall-it (нужны Docker и netns, у неё свой `make firewall-it`).
# Проверяется тестом build_scripts/tests/test_test_target_coverage.py.
NARROW_TEST_TARGETS := \
	keen-pbr-intercept-tests \
	keen-pbr-doh-tests \
	keen-pbr-background-task-diagnostics-tests \
	keen-pbr-cache-generation-tests \
	keen-pbr-native-tunnel-import-tests \
	keen-pbr-native-direct-observation-tests \
	keen-pbr-runtime-mutation-admission-tests \
	keen-pbr-conntrack-cleanup-coordinator-tests \
	keen-pbr-idle-stall-supervisor-tests \
	keen-pbr-rescue-tests \
	keen-pbr-keenetic-dns-refresh-tests \
	keen-pbr-dns-query-log-maintenance-tests \
	keen-pbr-router-info-cache-tests \
	keen-pbr-ndms-running-config-resource-tests \
	keen-pbr-ndms-interface-resource-tests \
	keen-pbr-ndms-http-config-resource-tests \
	keen-pbr-ndms-version-resource-tests \
	keen-pbr-resolver-stream-tests \
	keen-pbr-backup-restore-journal-tests \
	keen-pbr-maintenance-lock-tests \
	keen-pbr-update-lock-protocol-tests \
	keen-pbr-runtime-firewall-lifecycle-completion-tests \
	keen-pbr-runtime-firewall-owner-tests \
	keen-pbr-runtime-firewall-publication-tests \
	keen-pbr-internal-vpn-resolution-cache-tests \
	keen-pbr-runtime-resolver-generation-tests \
	keen-pbr-ipc-control-service-tests \
	keen-pbr-urltest-manager-tests \
	keen-pbr-interface-probe-tests \
	keen-pbr-runtime-routing-exact-tests \
	keen-pbr-route-failure-policy-tests \
	keen-pbr-runtime-cold-boot-terminal-policy-tests \
	keen-pbr-api-runtime-lifecycle-tests \
	keen-pbr-api-operation-errors-tests \
	keen-pbr-notifications-tests \
	keen-pbr-log-retention-tests \
	keen-pbr-subscription-refresh-tests \
	keen-pbr-subscription-backup-tests \
	keen-pbr-connections-history-tests \
	keen-pbr-tunnel-probe-review-tests \
	keen-pbr-firewall-cleanup-absence-tests \
	test_config_store

test: ## Build and run unit tests (doctest)
	sh -n install.sh
	python3 -m unittest build_scripts.tests.test_build_identity -v
	python3 -m unittest build_scripts.tests.test_test_target_coverage -v
	python3 -m unittest build_scripts.tests.test_ctest_discovery -v
	python3 -m unittest build_scripts.tests.test_pinned_versions -v
	python3 -m unittest build_scripts.tests.test_netlink_uapi_compat -v
	python3 -m unittest build_scripts.tests.test_interface_event_dispatch -v
	python3 -m unittest build_scripts.tests.test_interface_probe_execution -v
	$(MAKE) test-package-dns
	cmake -S . -B $(GCC_BUILD_DIR) $(GCC_CMAKE_FLAGS) -DBUILD_TESTS=ON \
		-DWITH_API=ON -DUSE_KEENETIC_API=ON $(TEST_CMAKE_FLAGS)
	cmake --build $(GCC_BUILD_DIR) --parallel $(BUILD_JOBS) --target keen-pbr keen-pbr-tests crash-diagnostics-smoke $(NARROW_TEST_TARGETS)
	@test "$$($(GCC_BUILD_DIR)/keen-pbr --version)" = \
	  "keen-pbr $(KEEN_PBR_VERSION) (build $(KEEN_PBR_RELEASE), commit $(KEEN_PBR_COMMIT))"
	python3 build_scripts/check-ctest-discovery.py --build-dir $(GCC_BUILD_DIR) \
		keen-pbr-tests crash-diagnostics-smoke $(NARROW_TEST_TARGETS)
	ctest --test-dir $(GCC_BUILD_DIR) --output-on-failure --no-tests=error \
		-L '^(native|package-lifecycle)$$'

.PHONY: test-doh test-dns-groups check-doh-daemon test-intercept test-intercept-runtime check-intercept-daemon
.PHONY: test-intercept-health check-intercept-health-daemon
.PHONY: test-intercept-cleanup check-intercept-cleanup-daemon
test-intercept-cleanup: test-intercept-runtime ## Address-scoped cleanup core and real firewall staging, no IPK

check-intercept-cleanup-daemon:
	cmake -S . -B $(GCC_BUILD_DIR) $(GCC_CMAKE_FLAGS) -DBUILD_TESTS=ON -DWITH_API=ON -DUSE_KEENETIC_API=ON -DCMAKE_EXPORT_COMPILE_COMMANDS=ON $(TEST_CMAKE_FLAGS)
	python3 build_scripts/check_dns_daemon_compilation.py $(GCC_BUILD_DIR) --intercept-cleanup
test-intercept-health: test-intercept
	cmake --build $(GCC_BUILD_DIR) --parallel $(BUILD_JOBS) --target keen-pbr-background-task-diagnostics-tests
	ctest --test-dir $(GCC_BUILD_DIR) --output-on-failure --no-tests=error -R '^keen-pbr-background-task-diagnostics-tests$$'
	cmake --build $(GCC_BUILD_DIR) --parallel $(BUILD_JOBS) --target keen-pbr-routing-list-review-tests
	$(GCC_BUILD_DIR)/tests/keen-pbr-routing-list-review-tests

check-intercept-health-daemon:
	cmake -S . -B $(GCC_BUILD_DIR) $(GCC_CMAKE_FLAGS) -DBUILD_TESTS=ON -DWITH_API=ON -DUSE_KEENETIC_API=ON -DCMAKE_EXPORT_COMPILE_COMMANDS=ON $(TEST_CMAKE_FLAGS)
	python3 build_scripts/check_dns_daemon_compilation.py $(GCC_BUILD_DIR) --intercept-health

test-dns-groups: test-doh test-dns-policy ## DNS groups, generation/STOP metadata and firewall detours; no IPK
	cmake --build $(GCC_BUILD_DIR) --parallel $(BUILD_JOBS) --target keen-pbr-routing-list-review-tests
	$(GCC_BUILD_DIR)/tests/keen-pbr-routing-list-review-tests

test-intercept-runtime: test-intercept ## Focused capture/publication/STOP and real firewall-builder regressions (no IPK)
	cmake --build $(GCC_BUILD_DIR) --parallel $(BUILD_JOBS) --target keen-pbr-routing-list-review-tests
	$(GCC_BUILD_DIR)/tests/keen-pbr-routing-list-review-tests

check-intercept-daemon: ## Compile four interception integration units only; no binary or IPK
	cmake -S . -B $(GCC_BUILD_DIR) $(GCC_CMAKE_FLAGS) -DBUILD_TESTS=ON -DWITH_API=ON -DUSE_KEENETIC_API=ON -DCMAKE_EXPORT_COMPILE_COMMANDS=ON $(TEST_CMAKE_FLAGS)
	python3 build_scripts/check_dns_daemon_compilation.py $(GCC_BUILD_DIR) --intercept

test-intercept: ## DNS/NFQUEUE + passive L7 core and lifecycle tests; no daemon or IPK
	cmake -S . -B $(GCC_BUILD_DIR) $(GCC_CMAKE_FLAGS) -DBUILD_TESTS=ON -DWITH_API=ON -DUSE_KEENETIC_API=ON $(TEST_CMAKE_FLAGS)
	cmake --build $(GCC_BUILD_DIR) --parallel $(BUILD_JOBS) --target keen-pbr-intercept keen-pbr-intercept-tests
	ctest --test-dir $(GCC_BUILD_DIR) --output-on-failure --no-tests=error -R '^keen-pbr-intercept-tests$$'

check-doh-daemon: ## Compile DNS/daemon integration units only; no binary, full suite or IPK
	cmake -S . -B $(GCC_BUILD_DIR) $(GCC_CMAKE_FLAGS) -DBUILD_TESTS=ON -DWITH_API=ON -DUSE_KEENETIC_API=ON -DCMAKE_EXPORT_COMPILE_COMMANDS=ON $(TEST_CMAKE_FLAGS)
	python3 build_scripts/check_dns_daemon_compilation.py $(GCC_BUILD_DIR)

test-doh: ## Local DoH transport, bootstrap, forwarder and publication rollback (no IPK)
	cmake -S . -B $(GCC_BUILD_DIR) $(GCC_CMAKE_FLAGS) -DBUILD_TESTS=ON -DWITH_API=ON -DUSE_KEENETIC_API=ON $(TEST_CMAKE_FLAGS)
	cmake --build $(GCC_BUILD_DIR) --parallel $(BUILD_JOBS) --target keen-pbr-doh-tests
	ctest --test-dir $(GCC_BUILD_DIR) --output-on-failure --no-tests=error -R '^keen-pbr-doh-tests$$'

test-dns-policy: ## Focused DNS configuration, generation, catalogue and dependency regressions (no IPK)
	cmake -S . -B $(GCC_BUILD_DIR) $(GCC_CMAKE_FLAGS) -DBUILD_TESTS=ON -DWITH_API=ON -DUSE_KEENETIC_API=ON $(TEST_CMAKE_FLAGS)
	cmake --build $(GCC_BUILD_DIR) --parallel $(BUILD_JOBS) --target keen-pbr-runtime-resolver-generation-tests keen-pbr-route-failure-policy-tests keen-pbr-list-query-tests
	ctest --test-dir $(GCC_BUILD_DIR) --output-on-failure --no-tests=error -R '^(keen-pbr-runtime-resolver-generation-tests|keen-pbr-route-failure-policy-tests)$$'
	$(GCC_BUILD_DIR)/tests/keen-pbr-list-query-tests

test-stop-update: ## Focused STOP, routing residue and package-update regressions (no IPK)
	python3 -m unittest build_scripts.tests.test_update_retry build_scripts.tests.test_control_gate -v
	sh -n install.sh
	sh -n packages/keenetic/keen-pbr/files/opt/etc/init.d/S80keen-pbr
	sh -n packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/rescue-update.sh
	cmake -S . -B $(GCC_BUILD_DIR) $(GCC_CMAKE_FLAGS) -DBUILD_TESTS=ON -DWITH_API=ON -DUSE_KEENETIC_API=ON $(TEST_CMAKE_FLAGS)
	cmake --build $(GCC_BUILD_DIR) --parallel $(BUILD_JOBS) --target keen-pbr-runtime-routing-exact-tests keen-pbr-runtime-firewall-owner-tests keen-pbr-rescue-tests
	ctest --test-dir $(GCC_BUILD_DIR) --output-on-failure --no-tests=error -R '^(keen-pbr-runtime-routing-exact-tests|keen-pbr-runtime-firewall-owner-tests|keen-pbr-rescue-tests)$$'
	$(BUSYBOX) sh tests/package_it/run-netfilter-hook-signals.sh packages/keenetic/keen-pbr/files/opt/etc/ndm/netfilter.d/50-keen-pbr-routing.sh packages/keenetic/keen-pbr/files/opt/etc/init.d/S80keen-pbr packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/rescue-startup-guard.sh packages/openwrt/keen-pbr/files/etc/init.d/keen-pbr packages/openwrt/keen-pbr/files/usr/lib/keen-pbr/firewall.sh packages/openwrt/keen-pbr/files/etc/hotplug.d/firewall/70-keen-pbr
	$(BUSYBOX) sh tests/package_it/run-keenetic-fastnat-lifecycle.sh packages/keenetic/keen-pbr/files/opt/etc/init.d/S80keen-pbr packages/keenetic/keen-pbr/files/prerm

test-package-dns: ## Run isolated Keenetic DNS and uninstall regressions without compiling
	python3 -m unittest build_scripts.tests.test_update_retry build_scripts.tests.test_control_gate -v
	python3 -m unittest build_scripts.tests.test_update_download_transport -v
	python3 -m unittest build_scripts.tests.test_debian_postinst_dns -v
	python3 -m unittest build_scripts.tests.test_installer_component_preservation -v
	python3 -m unittest build_scripts.tests.test_installer_first_run build_scripts.tests.test_installer_web_auth build_scripts.tests.test_installer_runtime_readiness build_scripts.tests.test_installer_language -v
	python3 -m unittest build_scripts.tests.test_transport_upgrade_state -v
	$(BUSYBOX) sh tests/package_it/run-dnsmasq-helper-timing.sh packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/dnsmasq.sh
	$(BUSYBOX) sh tests/package_it/run-dnsmasq-direct-fallback.sh packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/dnsmasq.sh
	$(BUSYBOX) sh tests/package_it/run-installer-dns-rollback.sh install.sh
	$(BUSYBOX) sh tests/package_it/run-uninstall-cleanup.sh "$(CURDIR)"
	$(BUSYBOX) sh tests/package_it/run-keenetic-fastnat-lifecycle.sh packages/keenetic/keen-pbr/files/opt/etc/init.d/S80keen-pbr packages/keenetic/keen-pbr/files/prerm
	$(BUSYBOX) sh tests/package_it/run-dnsmasq-helper-lkg.sh \
		packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/dnsmasq.sh \
		packages/openwrt/keen-pbr/files/usr/lib/keen-pbr/dnsmasq.sh \
		packages/debian/files/usr/lib/keen-pbr/dnsmasq.sh
	@for helper in \
		packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/dnsmasq.sh \
		packages/openwrt/keen-pbr/files/usr/lib/keen-pbr/dnsmasq.sh \
		packages/debian/files/usr/lib/keen-pbr/dnsmasq.sh; do \
		$(BUSYBOX) sh tests/test_dnsmasq_attempt_receipt.sh "$$helper" || exit 1; \
	done

test-api-operation-errors: ## Check additive API error codes without rebuilding the daemon
	cmake -S . -B $(GCC_BUILD_DIR) $(GCC_CMAKE_FLAGS) -DBUILD_TESTS=ON -DWITH_API=ON
	cmake --build $(GCC_BUILD_DIR) --parallel $(BUILD_JOBS) --target keen-pbr-api-operation-errors-tests
	$(GCC_BUILD_DIR)/tests/keen-pbr-api-operation-errors-tests

firewall-it-images: ## Build the Docker images for firewall integration tests (also compiles the harness inside Docker)
	docker build -t keen-pbr-firewall-it:iptables -f tests/firewall_it/docker/Dockerfile.iptables .
	docker build -t keen-pbr-firewall-it:nftables -f tests/firewall_it/docker/Dockerfile.nftables .

firewall-it: ## Run the Docker + netns firewall integration suite (builds images first)
	bash tests/firewall_it/scripts/run-suite.sh

clang-build: ## Configure and compile with Clang in a host-only build dir
	cmake -S . -B $(CLANG_BUILD_DIR) $(CLANG_CMAKE_FLAGS) $(CLANG_FEATURE_CMAKE_FLAGS)
	cmake --build $(CLANG_BUILD_DIR) --target keen-pbr

clang-check-production: ## Check production thread safety plus the compiler diagnostic smoke
	cmake -S . -B $(CLANG_BUILD_DIR) $(CLANG_CMAKE_FLAGS) $(CLANG_FEATURE_CMAKE_FLAGS) -DBUILD_TESTS=ON -DENABLE_THREAD_SAFETY_ANALYSIS=ON
	cmake --build $(CLANG_BUILD_DIR) --parallel $(BUILD_JOBS) --target keen-pbr thread-safety-smoke

clang-check: ## Compile with Clang thread-safety analysis enabled; never runs binaries
	cmake -S . -B $(CLANG_BUILD_DIR) $(CLANG_CMAKE_FLAGS) $(CLANG_FEATURE_CMAKE_FLAGS) -DBUILD_TESTS=ON -DENABLE_THREAD_SAFETY_ANALYSIS=ON
	cmake --build $(CLANG_BUILD_DIR) --parallel $(BUILD_JOBS) --target keen-pbr keen-pbr-tests thread-safety-smoke

CLANGD_TIDY_ARGS ?=

clang-tidy: ## Run clangd-tidy against project-owned sources using the Clang compile database
	cmake -S . -B $(CLANG_BUILD_DIR) $(CLANG_CMAKE_FLAGS) $(CLANG_FEATURE_CMAKE_FLAGS) -DBUILD_TESTS=ON -DENABLE_THREAD_SAFETY_ANALYSIS=ON
	bash build_scripts/run-clangd-tidy.sh "$(abspath $(CLANG_BUILD_DIR))" $(CLANGD_TIDY_ARGS)

# Короткий бюджет для PR. Длинный nightly-прогон с сохраняемым corpus — отдельно:
# FUZZ_TIME=3600 make fuzz, а выросший corpus складывать вне репозитория.
FUZZ_TIME ?= 120
fuzz: ## Build and run the libFuzzer targets (requires Clang)
	cmake -S . -B build/cmake-fuzz -G Ninja -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTS=ON \
		-DKEEN_PBR_FUZZ=ON -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++
	cmake --build build/cmake-fuzz --parallel $(BUILD_JOBS) --target \
		keen-pbr-fuzz-srs keen-pbr-fuzz-config keen-pbr-fuzz-list \
		keen-pbr-fuzz-iptables keen-pbr-fuzz-conntrack
	python3 tests/fuzz/make-srs-corpus.py
	python3 tests/fuzz/make-config-corpus.py
	python3 tests/fuzz/make-list-corpus.py
	python3 tests/fuzz/make-iptables-corpus.py
	python3 tests/fuzz/make-conntrack-corpus.py
	build/cmake-fuzz/tests/keen-pbr-fuzz-srs \
		-max_total_time=$(FUZZ_TIME) -max_len=65536 -rss_limit_mb=2048 \
		tests/fuzz/corpus/srs
	build/cmake-fuzz/tests/keen-pbr-fuzz-config \
		-max_total_time=$(FUZZ_TIME) -max_len=262144 -rss_limit_mb=2048 \
		tests/fuzz/corpus/config
	build/cmake-fuzz/tests/keen-pbr-fuzz-list \
		-max_total_time=$(FUZZ_TIME) -max_len=65536 -rss_limit_mb=2048 \
		tests/fuzz/corpus/list
	build/cmake-fuzz/tests/keen-pbr-fuzz-iptables \
		-max_total_time=$(FUZZ_TIME) -max_len=65536 -rss_limit_mb=2048 \
		tests/fuzz/corpus/iptables
	build/cmake-fuzz/tests/keen-pbr-fuzz-conntrack \
		-max_total_time=$(FUZZ_TIME) -max_len=65536 -rss_limit_mb=2048 \
		tests/fuzz/corpus/conntrack

CLANG_TIDY_BUILD_DIR := build/cmake-clang-tidy
clang-tidy-curated: ## Run clang-tidy over the highest-risk directories (see build_scripts/clang-tidy-baseline.md)
	cmake -S . -B $(CLANG_TIDY_BUILD_DIR) -G Ninja -DCMAKE_BUILD_TYPE=Release \
		-DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ \
		-DWITH_API=ON -DUSE_KEENETIC_API=ON -DBUILD_TESTS=ON \
		-DCMAKE_EXPORT_COMPILE_COMMANDS=ON
	bash build_scripts/run-clang-tidy-curated.sh "$(abspath $(CLANG_TIDY_BUILD_DIR))"

clean: ## Remove compiled artifacts
	rm -rf $(GCC_BUILD_DIR) $(CLANG_BUILD_DIR) build/cmake-aarch64 build/cmake-sanitize build/cmake-fuzz build/cmake-clang-tidy build/cmake-werror build/cross-toolchain build/dist \
	       build/debian-src-full build/debian-src-headless build/packages

distclean: ## Remove all build artifacts including downloaded SDKs
	rm -rf build/ $(GCC_BUILD_DIR) $(CLANG_BUILD_DIR)

## Cross-compilation for aarch64_cortex-a53 + deploy ##########################

CROSS_TOOLCHAIN_DIR   := build/cross-toolchain
CROSS_TOOLCHAIN_STAMP := $(CROSS_TOOLCHAIN_DIR)/.stamp-extracted
CROSS_BUILD_DIR       := build/cmake-aarch64
CROSS_BIN             := $(DIST_DIR)/keen-pbr-aarch64
CROSS_DEBUG_BIN       := $(DIST_DIR)/keen-pbr-aarch64.debug
CROSS_OBJCOPY         := $(shell ls $(CROSS_TOOLCHAIN_DIR)/toolchain-*/bin/aarch64-openwrt-linux-musl-objcopy 2>/dev/null | head -1)
# runas.so (LD_PRELOAD'd by the compiler wrapper) uses STAGING_DIR to redirect
# the compiler's baked-in absolute sysroot paths to the actual extracted location.
# Without this, the compiler falls through to the host /usr/include (glibc).
CROSS_STAGING_DIR     := $(abspath $(CROSS_TOOLCHAIN_DIR))/sdk/staging_dir

# URL of the OpenWrt SDK .tar.zst for an aarch64_cortex-a53 target.
# Example: https://downloads.openwrt.org/releases/24.10.4/targets/rockchip/armv8/openwrt-sdk-24.10.4-rockchip-armv8_gcc-13.3.0_musl.Linux-x86_64.tar.zst
OPENWRT_SDK_URL ?= https://archive.openwrt.org/releases/24.10.3/targets/mediatek/filogic/openwrt-sdk-24.10.3-mediatek-filogic_gcc-13.3.0_musl.Linux-x86_64.tar.zst

# SFTP deploy settings — pass as environment variables
ROUTER_HOST ?=
ROUTER_USER ?= root
ROUTER_PORT ?= 22
ROUTER_DEST ?= /tmp/keen-pbr

cross-setup: ## Download OpenWrt SDK and build cross-compile deps (no Docker; requires OPENWRT_SDK_URL)
	@test -n "$(OPENWRT_SDK_URL)" || { \
		echo "Error: OPENWRT_SDK_URL is not set."; \
		echo "Example: https://downloads.openwrt.org/releases/24.10.4/targets/rockchip/armv8/openwrt-sdk-24.10.4-rockchip-armv8_gcc-13.3.0_musl.Linux-x86_64.tar.zst"; \
		exit 1; }
	OPENWRT_SDK_URL=$(OPENWRT_SDK_URL) packages/cross-setup.sh $(CROSS_TOOLCHAIN_DIR)

$(CROSS_TOOLCHAIN_STAMP):
	$(MAKE) cross-setup

cross-build: $(CROSS_TOOLCHAIN_STAMP) ## Cross-compile for aarch64_cortex-a53 directly (fast, no Docker)
	STAGING_DIR=$(CROSS_STAGING_DIR) cmake -S . -B $(CROSS_BUILD_DIR) \
		-DCMAKE_TOOLCHAIN_FILE=cmake/toolchain-aarch64-openwrt.cmake \
		-DKEEN_PBR_COMMIT:STRING=$(KEEN_PBR_COMMIT) \
		-DCMAKE_BUILD_TYPE=MinSizeRel \
		-DCMAKE_CXX_FLAGS_MINSIZEREL="-Os -DNDEBUG -g1" \
		-DWITH_API=ON
	# BUILD_JOBS, like every other build target here, instead of a hardcoded
	# nproc. A machine with many cores and modest RAM - 20 cores and 8 GB is
	# enough - runs that many cc1plus processes straight into the OOM killer,
	# and the failure reads as "Killed signal terminated program cc1plus"
	# rather than as anything to do with memory.
	STAGING_DIR=$(CROSS_STAGING_DIR) cmake --build $(CROSS_BUILD_DIR) --parallel $(BUILD_JOBS)
	@mkdir -p $(DIST_DIR)
	# Extract full debug symbols into a separate .debug file (stays on the host)
	$(CROSS_OBJCOPY) --only-keep-debug $(CROSS_BUILD_DIR)/keen-pbr $(CROSS_DEBUG_BIN)
	# Strip DWARF from deployed binary; raw crash PCs still resolve against host-side .debug.
	$(CROSS_OBJCOPY) --strip-debug --add-gnu-debuglink=$(CROSS_DEBUG_BIN) \
		$(CROSS_BUILD_DIR)/keen-pbr $(CROSS_BIN)
	@echo "Binary:        $(CROSS_BIN)"
	@echo "Debug symbols: $(CROSS_DEBUG_BIN)"
	@echo "Resolve crash addresses: addr2line -Cfpie $(CROSS_DEBUG_BIN) <addr...>"

cross-deploy: cross-build ## Cross-compile and upload binary to router via SFTP (requires ROUTER_HOST)
	@test -n "$(ROUTER_HOST)" || { echo "Error: ROUTER_HOST is not set"; exit 1; }
	@echo "Uploading to $(ROUTER_USER)@$(ROUTER_HOST):$(ROUTER_DEST) ..."
	printf 'put $(CROSS_BIN) $(ROUTER_DEST)\nchmod 755 $(ROUTER_DEST)\n' | \
		sftp -P $(ROUTER_PORT) $(ROUTER_USER)@$(ROUTER_HOST)
	@echo "Done."

-include docker/build.mk
-include build_scripts/openwrt.mk
-include build_scripts/keenetic.mk
-include build_scripts/debian.mk
-include build_scripts/repository.mk

## Help ########################################################################

help: ## Show this help
	@grep -hE '^[a-zA-Z_-]+:.*##' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*## "}; {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'
