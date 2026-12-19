#include "src/dhcp_devman.h"
#include "src/health_check.h"

#include <swss/dbconnector.h>
#include <swss/table.h>

#include <cassert>
#include <cstdio>
#include <memory>
#include <mutex>
#include <set>
#include <utility>

std::shared_ptr<swss::DBConnector> mConfigDbPtr;
std::shared_ptr<swss::DBConnector> mStateDbPtr;
std::shared_ptr<swss::Table> mStateDbMuxTablePtr;
std::mutex mux_table_lock;

using HealthCheck = std::pair<std::string, dhcp_device_check_t>;
static std::multiset<HealthCheck> health_checks;

// Stub kernel interface discovery and health status reads. Registration and
// health-check dispatch use the production device manager and health module.
dhcp_device_context_t *dhcp_device_init(const char *ifname, char intf_type)
{
    assert(intf_type == 'm');
    auto *context = new dhcp_device_context_t{};
    std::snprintf(context->intf, sizeof(context->intf), "%s", ifname);
    context->intf_type = DHCP_DEVICE_INTF_TYPE_MGMT;
    return context;
}

void dhcp_device_get_ip(const dhcp_device_context_t *, in_addr *, in6_addr *, in6_addr *)
{
    assert(false);
}

int initialize_intf_mac_and_ip_addr(dhcp_device_context_t *)
{
    assert(false);
    return -1;
}

void dhcp_device_free(dhcp_device_context_t *context)
{
    delete context;
}

void dhcp_device_print_status(const std::string &, dhcp_counters_type_t)
{
    assert(false);
}

dhcp_mon_status_t dhcp_device_get_status(const std::string &ifname, dhcp_device_check_t check_type)
{
    health_checks.emplace(ifname, check_type);
    return DHCP_MON_STATUS_HEALTHY;
}

static void expect_health_checks(const std::multiset<HealthCheck> &expected)
{
    health_checks.clear();
    initialize_dhcp_relay_health();
    check_dhcp_relay_health();
    assert(health_checks == expected);
}

int main()
{
    agg_dev_all = "Agg-Vlan1000";
    dhcpv4_enabled = true;
    dhcpv6_enabled = true;
    std::multiset<HealthCheck> expected{
        {agg_dev_all, DHCP_DEVICE_CHECK_POSITIVE},
        {agg_dev_all, DHCP_DEVICE_CHECK_POSITIVE_V6},
    };

    assert(dhcp_devman_add_intf("eth0", 'm') == 0);
    assert(dhcp_devman_is_tracked_interface("eth0"));
    const auto *eth0 = dhcp_devman_get_device_context("eth0");
    assert(eth0 && eth0->intf_type == DHCP_DEVICE_INTF_TYPE_MGMT);
    expected.emplace("eth0", DHCP_DEVICE_CHECK_NEGATIVE);
    expected.emplace("eth0", DHCP_DEVICE_CHECK_NEGATIVE_V6);
    expect_health_checks(expected);
    std::puts("PASS one management interface and its IPv4 and IPv6 checks");
    std::fflush(stdout);

    assert(dhcp_devman_add_intf("eth0", 'm') == 0);
    assert(dhcp_devman_get_device_context("eth0") == eth0);
    assert(intfs.size() == 1);
    expect_health_checks(expected);
    std::puts("PASS duplicate management registration");
    std::fflush(stdout);

    assert(dhcp_devman_add_intf("eth1", 'm') == 0);
    assert(dhcp_devman_is_tracked_interface("eth1"));
    const auto *eth1 = dhcp_devman_get_device_context("eth1");
    assert(eth1 && eth1->intf_type == DHCP_DEVICE_INTF_TYPE_MGMT);
    assert(dhcp_devman_get_device_context("eth0") == eth0);
    assert(intfs.size() == 2);
    expected.emplace("eth1", DHCP_DEVICE_CHECK_NEGATIVE);
    expected.emplace("eth1", DHCP_DEVICE_CHECK_NEGATIVE_V6);
    expect_health_checks(expected);
    std::puts("PASS two management interfaces with IPv4 and IPv6 checks on each");

    dhcp_devman_free();
}
