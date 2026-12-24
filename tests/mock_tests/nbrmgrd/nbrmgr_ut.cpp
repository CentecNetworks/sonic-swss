#include "gtest/gtest.h"
#include <iostream>
#include <netlink/netlink.h>
#include <netlink/msg.h>
#include <linux/neighbour.h>
#include <net/if.h>
#include "../mock_table.h"
#include "warm_restart.h"
#include "nbrmgr.h"

extern int (*callback)(const std::string &cmd, std::string &stdout);
extern std::vector<std::string> mockCallArgs;

struct CapturedNeighborRequest
{
    int state;
    unsigned int neighborFlags;
    int family;
    int messageFlags;
    int messageType;
};

static std::vector<CapturedNeighborRequest> capturedNeighborRequests;
static std::vector<std::string> operationOrder;
static int mockNlSendResult;
static int mockExecResult;

/*
 * Wrap netlink and interface functions to avoid real kernel interaction.
 * setNeighbor() calls nl_socket_alloc, nl_connect, if_nametoindex, and
 * nl_send_auto. We intercept nl_send_auto to record the call and
 * if_nametoindex to return a dummy index.
 */
extern "C" {

struct nl_sock *__wrap_nl_socket_alloc(void)
{
    /* Return a non-null fake pointer; nl_sock is opaque so cast from raw memory */
    static char fake_sock_mem[256];
    return reinterpret_cast<struct nl_sock *>(fake_sock_mem);
}

int __wrap_nl_connect(struct nl_sock *sk, int protocol)
{
    return 0;
}

int __wrap_nl_send_auto(struct nl_sock *sk, struct nl_msg *msg)
{
    struct nlmsghdr *hdr = nlmsg_hdr(msg);
    struct ndmsg *nd = static_cast<struct ndmsg *>(NLMSG_DATA(hdr));
    capturedNeighborRequests.push_back(
        {nd->ndm_state, nd->ndm_flags, nd->ndm_family, hdr->nlmsg_flags, hdr->nlmsg_type});
    operationOrder.push_back("netlink");
    return mockNlSendResult;
}

/* Control whether nlmsg_alloc returns NULL to simulate setNeighbor failure */
static bool mock_nlmsg_alloc_fail = false;

struct nl_msg *__real_nlmsg_alloc(void);

struct nl_msg *__wrap_nlmsg_alloc(void)
{
    if (mock_nlmsg_alloc_fail)
    {
        return nullptr;
    }
    return __real_nlmsg_alloc();
}

unsigned int __wrap_if_nametoindex(const char *ifname)
{
    /* Return a dummy interface index */
    return 1;
}

}

int noop_cb(const std::string &cmd, std::string &out){
    mockCallArgs.push_back(cmd);
    operationOrder.push_back("ndisc6");
    return mockExecResult;
}

namespace nbrmgr_ut
{
    class TestableNbrMgr : public swss::NbrMgr
    {
    public:
        using swss::NbrMgr::NbrMgr;
        using Orch::getExecutor;
    };

    struct NbrMgrTest : public ::testing::Test
    {
        std::shared_ptr<swss::DBConnector> m_config_db;
        std::shared_ptr<swss::DBConnector> m_app_db;
        std::shared_ptr<swss::DBConnector> m_state_db;

        virtual void SetUp() override
        {
            testing_db::reset();
            m_config_db = std::make_shared<swss::DBConnector>("CONFIG_DB", 0);
            m_app_db = std::make_shared<swss::DBConnector>("APPL_DB", 0);
            m_state_db = std::make_shared<swss::DBConnector>("STATE_DB", 0);

            swss::WarmStart::initialize("nbrmgrd", "swss");

            mockCallArgs.clear();
            capturedNeighborRequests.clear();
            operationOrder.clear();
            mock_nlmsg_alloc_fail = false;
            mockNlSendResult = 0;
            mockExecResult = 0;
            callback = noop_cb;
        }

        void processFailedNeighborRequest(TestableNbrMgr& nbrmgr, const std::string& key)
        {
            swss::Table failedNeighTable(m_app_db.get(), APP_NEIGH_FAILED_TABLE_NAME);
            failedNeighTable.set(key, {{"NULL", "NULL"}});
            std::vector<swss::FieldValueTuple> values;
            ASSERT_TRUE(failedNeighTable.get(key, values));

            auto executor = nbrmgr.getExecutor(APP_NEIGH_FAILED_TABLE_NAME);
            ASSERT_NE(executor, nullptr);
            executor->execute();
        }

        void enableDualTor()
        {
            swss::Table peerSwitchTable(m_config_db.get(), CFG_PEER_SWITCH_TABLE_NAME);
            peerSwitchTable.set("peer_switch_hostname", {{"address_ipv4", "10.0.0.1"}});
        }

        bool hasPendingFailedNeighborTask(TestableNbrMgr& nbrmgr)
        {
            auto consumer = dynamic_cast<Consumer *>(nbrmgr.getExecutor(APP_NEIGH_FAILED_TABLE_NAME));
            EXPECT_NE(consumer, nullptr);
            return consumer && !consumer->m_toSync.empty();
        }

        /*
         * The mocked SubscriberStateTable::pops only emits SET commands and
         * consumes the backing table, so test events are pushed directly
         * into the consumer's m_toSync and processed via doTask(), which
         * keeps the mocked STATE_DB data intact for the gate checks.
         */
        void injectNeighConfigEvent(TestableNbrMgr& nbrmgr, const std::string& key, const std::string& op,
                                    const std::vector<swss::FieldValueTuple>& fvs = {})
        {
            auto executor = nbrmgr.getExecutor(CFG_NEIGH_TABLE_NAME);
            ASSERT_NE(executor, nullptr);
            auto consumer = dynamic_cast<Consumer *>(executor);
            ASSERT_NE(consumer, nullptr);
            swss::KeyOpFieldsValuesTuple kco;
            kfvKey(kco) = key;
            kfvOp(kco) = op;
            kfvFieldsValues(kco) = fvs;
            consumer->m_toSync.erase(key);
            consumer->m_toSync.emplace(key, kco);
            nbrmgr.doTask(*consumer);
        }

        void injectStateIntfEvent(TestableNbrMgr& nbrmgr, const std::string& key, const std::string& op)
        {
            auto executor = nbrmgr.getExecutor(STATE_INTERFACE_TABLE_NAME);
            ASSERT_NE(executor, nullptr);
            auto consumer = dynamic_cast<Consumer *>(executor);
            ASSERT_NE(consumer, nullptr);
            swss::KeyOpFieldsValuesTuple kco;
            kfvKey(kco) = key;
            kfvOp(kco) = op;
            consumer->m_toSync.erase(key);
            consumer->m_toSync.emplace(key, kco);
            nbrmgr.doTask(*consumer);
        }

        void injectStateTableEvent(TestableNbrMgr& nbrmgr, const std::string& tableName,
                                   const std::string& key, const std::string& op,
                                   const std::vector<swss::FieldValueTuple>& fvs)
        {
            auto executor = nbrmgr.getExecutor(tableName);
            ASSERT_NE(executor, nullptr);
            auto consumer = dynamic_cast<Consumer *>(executor);
            ASSERT_NE(consumer, nullptr);
            swss::KeyOpFieldsValuesTuple kco;
            kfvKey(kco) = key;
            kfvOp(kco) = op;
            kfvFieldsValues(kco) = fvs;
            consumer->m_toSync.erase(key);
            consumer->m_toSync.emplace(key, kco);
            nbrmgr.doTask(*consumer);
        }

        size_t pendingNeighConfigTasks(TestableNbrMgr& nbrmgr, const std::string& key)
        {
            auto executor = nbrmgr.getExecutor(CFG_NEIGH_TABLE_NAME);
            auto consumer = dynamic_cast<Consumer *>(executor);
            EXPECT_NE(consumer, nullptr);
            return consumer ? consumer->m_toSync.count(key) : 0;
        }

        void markIntfReady(const std::string& alias)
        {
            swss::Table stateIntfTable(m_state_db.get(), STATE_INTERFACE_TABLE_NAME);
            stateIntfTable.hset(alias, "vrf", "");
        }

        void addIntfPrefix(const std::string& alias, const std::string& prefix)
        {
            swss::Table stateIntfTable(m_state_db.get(), STATE_INTERFACE_TABLE_NAME);
            stateIntfTable.hset(alias + "|" + prefix, "state", "ok");
        }

        void removeIntfPrefix(const std::string& alias, const std::string& prefix)
        {
            swss::Table stateIntfTable(m_state_db.get(), STATE_INTERFACE_TABLE_NAME);
            stateIntfTable.del(alias + "|" + prefix);
        }

        void setStaticNeighConfig(const std::string& alias, const std::string& ip, const std::string& mac)
        {
            swss::Table neighTable(m_config_db.get(), CFG_NEIGH_TABLE_NAME);
            neighTable.set(alias + "|" + ip,
                           {{"neigh", mac},
                            {"family", ip.find(':') == std::string::npos ? "IPv4" : "IPv6"}});
        }
    };

    /*
     * Test that when NEIGH_RESOLVE_TABLE is empty at startup,
     * NbrMgr constructs successfully without errors.
     */
    TEST_F(NbrMgrTest, ReconcileEmptyTable)
    {
        std::vector<std::string> cfg_nbr_tables = {CFG_NEIGH_TABLE_NAME};

        /* No entries in NEIGH_RESOLVE_TABLE - should construct without issue */
        swss::NbrMgr nbrmgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_nbr_tables);

        /* Verify the table is indeed empty */
        swss::Table neighResolveTable(m_app_db.get(), APP_NEIGH_RESOLVE_TABLE_NAME);
        std::vector<std::string> keys;
        neighResolveTable.getKeys(keys);
        ASSERT_TRUE(keys.empty());
    }

    /*
     * Test that pre-existing entries in NEIGH_RESOLVE_TABLE are
     * picked up and processed during NbrMgr construction.
     */
    TEST_F(NbrMgrTest, ReconcilePendingEntries)
    {
        std::vector<std::string> cfg_nbr_tables = {CFG_NEIGH_TABLE_NAME};

        /* Pre-populate NEIGH_RESOLVE_TABLE with entries (simulating entries
         * left over from before a restart) */
        swss::Table neighResolveTable(m_app_db.get(), APP_NEIGH_RESOLVE_TABLE_NAME);
        std::vector<swss::FieldValueTuple> fvs;
        fvs.emplace_back("family", "IPv4");
        neighResolveTable.set("Ethernet0:10.0.0.1", fvs);
        neighResolveTable.set("Ethernet4:10.0.0.3", fvs);

        /* Verify entries exist before construction */
        std::vector<std::string> keys;
        neighResolveTable.getKeys(keys);
        ASSERT_EQ(keys.size(), 2u);

        /* Construct NbrMgr - reconciliation should process these entries */
        swss::NbrMgr nbrmgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_nbr_tables);

        /* NbrMgr constructor calls setNeighbor for each entry via
         * reconcileNeighResolveTable. Since setNeighbor uses netlink
         * (wrapped here), we verify construction succeeds without error.
         * The entries are resolved via netlink, not removed from the table
         * (orchagent removes them after neighbor is learned). */
    }

    /*
     * Test reconciliation with IPv6 entries.
     */
    TEST_F(NbrMgrTest, ReconcileIPv6Entries)
    {
        std::vector<std::string> cfg_nbr_tables = {CFG_NEIGH_TABLE_NAME};

        swss::Table neighResolveTable(m_app_db.get(), APP_NEIGH_RESOLVE_TABLE_NAME);
        std::vector<swss::FieldValueTuple> fvs;
        fvs.emplace_back("family", "IPv6");
        neighResolveTable.set("Ethernet0:2000::2", fvs);
        neighResolveTable.set("Ethernet4:2001::2", fvs);

        swss::NbrMgr nbrmgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_nbr_tables);

        /* Verify construction completes - IPv6 entries are reconciled */
    }

    /*
     * Test that entries with invalid key format (no ':' separator)
     * are skipped during reconciliation.
     */
    TEST_F(NbrMgrTest, ReconcileInvalidKeyFormat)
    {
        std::vector<std::string> cfg_nbr_tables = {CFG_NEIGH_TABLE_NAME};

        swss::Table neighResolveTable(m_app_db.get(), APP_NEIGH_RESOLVE_TABLE_NAME);
        std::vector<swss::FieldValueTuple> fvs;
        /* Valid entry */
        neighResolveTable.set("Ethernet0:10.0.0.1", fvs);
        /* Invalid entry - no ':' separator */
        neighResolveTable.set("InvalidKeyNoSeparator", fvs);

        std::vector<std::string> keys;
        neighResolveTable.getKeys(keys);
        ASSERT_EQ(keys.size(), 2u);

        /* Should not crash; invalid key is skipped, valid key is processed */
        swss::NbrMgr nbrmgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_nbr_tables);
    }

    /*
     * Test that setNeighbor failure during reconciliation is handled
     * gracefully (logs warning, continues with remaining entries).
     */
    TEST_F(NbrMgrTest, ReconcileSetNeighborFailure)
    {
        std::vector<std::string> cfg_nbr_tables = {CFG_NEIGH_TABLE_NAME};

        swss::Table neighResolveTable(m_app_db.get(), APP_NEIGH_RESOLVE_TABLE_NAME);
        std::vector<swss::FieldValueTuple> fvs;
        neighResolveTable.set("Ethernet0:10.0.0.1", fvs);
        neighResolveTable.set("Ethernet4:10.0.0.3", fvs);

        /* Force nlmsg_alloc to fail, causing setNeighbor to return false */
        mock_nlmsg_alloc_fail = true;

        /* Should not crash; failures are logged as warnings */
        swss::NbrMgr nbrmgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_nbr_tables);
    }

    TEST_F(NbrMgrTest, ProcessFailedIpv6Neighbor)
    {
        std::vector<std::string> cfg_nbr_tables = {CFG_NEIGH_TABLE_NAME};
        enableDualTor();
        TestableNbrMgr nbrmgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_nbr_tables);
        processFailedNeighborRequest(nbrmgr, "Vlan1000:2001:db8::1");

        ASSERT_EQ(capturedNeighborRequests.size(), 1u);
        EXPECT_EQ(capturedNeighborRequests[0].state, NUD_INCOMPLETE);
        EXPECT_EQ(capturedNeighborRequests[0].neighborFlags, 0u);
        EXPECT_EQ(capturedNeighborRequests[0].family, AF_INET6);
        EXPECT_EQ(capturedNeighborRequests[0].messageFlags & NLM_F_CREATE, 0);
        EXPECT_NE(capturedNeighborRequests[0].messageFlags & NLM_F_REPLACE, 0);
        EXPECT_NE(capturedNeighborRequests[0].messageFlags & NLM_F_ACK, 0);

        ASSERT_EQ(mockCallArgs.size(), 1u);
        EXPECT_EQ(mockCallArgs[0], "/usr/bin/ndisc6 -q -r 1 -w 0 \"2001:db8::1\" \"Vlan1000\"");
        EXPECT_EQ(operationOrder, (std::vector<std::string>{"netlink", "ndisc6"}));
        EXPECT_FALSE(hasPendingFailedNeighborTask(nbrmgr));
    }

    TEST_F(NbrMgrTest, NetlinkSendFailureIsBestEffort)
    {
        std::vector<std::string> cfg_nbr_tables = {CFG_NEIGH_TABLE_NAME};
        enableDualTor();
        TestableNbrMgr nbrmgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_nbr_tables);
        mockNlSendResult = -NLE_FAILURE;
        processFailedNeighborRequest(nbrmgr, "Vlan1000:2001:db8::2");

        ASSERT_EQ(capturedNeighborRequests.size(), 1u);
        EXPECT_TRUE(mockCallArgs.empty());
        EXPECT_EQ(operationOrder, (std::vector<std::string>{"netlink"}));
        EXPECT_FALSE(hasPendingFailedNeighborTask(nbrmgr));
    }

    TEST_F(NbrMgrTest, NoSolicitationResponseIsSuccess)
    {
        std::vector<std::string> cfg_nbr_tables = {CFG_NEIGH_TABLE_NAME};
        enableDualTor();
        TestableNbrMgr nbrmgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_nbr_tables);
        mockExecResult = 2;
        processFailedNeighborRequest(nbrmgr, "Vlan1000:2001:db8::4");

        EXPECT_EQ(capturedNeighborRequests.size(), 1u);
        EXPECT_EQ(mockCallArgs.size(), 1u);
        EXPECT_FALSE(hasPendingFailedNeighborTask(nbrmgr));
    }

    TEST_F(NbrMgrTest, SolicitationExecutionFailureIsBestEffort)
    {
        std::vector<std::string> cfg_nbr_tables = {CFG_NEIGH_TABLE_NAME};
        enableDualTor();
        TestableNbrMgr nbrmgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_nbr_tables);
        mockExecResult = 1;
        processFailedNeighborRequest(nbrmgr, "Vlan1000:2001:db8::5");

        EXPECT_EQ(capturedNeighborRequests.size(), 1u);
        EXPECT_EQ(mockCallArgs.size(), 1u);
        EXPECT_FALSE(hasPendingFailedNeighborTask(nbrmgr));
    }

    TEST_F(NbrMgrTest, RejectsIpv4FailedNeighborRequest)
    {
        std::vector<std::string> cfg_nbr_tables = {CFG_NEIGH_TABLE_NAME};
        enableDualTor();
        TestableNbrMgr nbrmgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_nbr_tables);
        processFailedNeighborRequest(nbrmgr, "Vlan1000:192.0.2.1");

        EXPECT_TRUE(capturedNeighborRequests.empty());
        EXPECT_TRUE(mockCallArgs.empty());
    }

    TEST_F(NbrMgrTest, RejectsMalformedFailedNeighborRequest)
    {
        std::vector<std::string> cfg_nbr_tables = {CFG_NEIGH_TABLE_NAME};
        enableDualTor();
        TestableNbrMgr nbrmgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_nbr_tables);
        processFailedNeighborRequest(nbrmgr, "invalid-key");

        EXPECT_TRUE(capturedNeighborRequests.empty());
        EXPECT_TRUE(mockCallArgs.empty());
    }

    TEST_F(NbrMgrTest, RejectsEmptyInterfaceFailedNeighborRequest)
    {
        std::vector<std::string> cfg_nbr_tables = {CFG_NEIGH_TABLE_NAME};
        enableDualTor();
        TestableNbrMgr nbrmgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_nbr_tables);
        processFailedNeighborRequest(nbrmgr, ":2001:db8::6");

        EXPECT_TRUE(capturedNeighborRequests.empty());
        EXPECT_TRUE(mockCallArgs.empty());
        EXPECT_FALSE(hasPendingFailedNeighborTask(nbrmgr));
    }

    TEST_F(NbrMgrTest, DoesNotSubscribeToFailedNeighborTableOnNonDualTor)
    {
        std::vector<std::string> cfg_nbr_tables = {CFG_NEIGH_TABLE_NAME};
        TestableNbrMgr nbrmgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_nbr_tables);

        EXPECT_EQ(nbrmgr.getExecutor(APP_NEIGH_FAILED_TABLE_NAME), nullptr);
    }

    TEST_F(NbrMgrTest, SubscribesToStateIntfTable)
    {
        std::vector<std::string> cfg_nbr_tables = {CFG_NEIGH_TABLE_NAME};
        TestableNbrMgr nbrmgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_nbr_tables);

        EXPECT_NE(nbrmgr.getExecutor(STATE_INTERFACE_TABLE_NAME), nullptr);
    }

    TEST_F(NbrMgrTest, SubscribesToStatePortAndLagTables)
    {
        std::vector<std::string> cfg_nbr_tables = {CFG_NEIGH_TABLE_NAME};
        TestableNbrMgr nbrmgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_nbr_tables);

        EXPECT_NE(nbrmgr.getExecutor(STATE_PORT_TABLE_NAME), nullptr);
        EXPECT_NE(nbrmgr.getExecutor(STATE_LAG_TABLE_NAME), nullptr);
    }

    /*
     * Link up on a routed port replays its statically configured neighbors:
     * the kernel flushed them (including NUD_PERMANENT) when the port went
     * down and nothing else re-programs them.
     */
    TEST_F(NbrMgrTest, PortUpReplaysStaticNeigh)
    {
        std::vector<std::string> cfg_nbr_tables = {CFG_NEIGH_TABLE_NAME};
        TestableNbrMgr nbrmgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_nbr_tables);

        markIntfReady("Ethernet9");
        addIntfPrefix("Ethernet9", "9.1.1.1/24");
        setStaticNeighConfig("Ethernet9", "9.1.1.2", "00:00:00:00:00:01");

        injectStateTableEvent(nbrmgr, STATE_PORT_TABLE_NAME, "Ethernet9", SET_COMMAND,
                              {{"netdev_oper_status", "up"}});

        ASSERT_EQ(capturedNeighborRequests.size(), 1u);
        EXPECT_EQ(capturedNeighborRequests[0].messageType, RTM_NEWNEIGH);
        EXPECT_EQ(capturedNeighborRequests[0].state, NUD_PERMANENT);
        EXPECT_EQ(capturedNeighborRequests[0].family, AF_INET);
    }

    /* Link down must not replay anything. */
    TEST_F(NbrMgrTest, PortDownDoesNotReplay)
    {
        std::vector<std::string> cfg_nbr_tables = {CFG_NEIGH_TABLE_NAME};
        TestableNbrMgr nbrmgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_nbr_tables);

        markIntfReady("Ethernet9");
        addIntfPrefix("Ethernet9", "9.1.1.1/24");
        setStaticNeighConfig("Ethernet9", "9.1.1.2", "00:00:00:00:00:01");

        injectStateTableEvent(nbrmgr, STATE_PORT_TABLE_NAME, "Ethernet9", SET_COMMAND,
                              {{"netdev_oper_status", "down"}});

        EXPECT_TRUE(capturedNeighborRequests.empty());
    }

    /* LAG link up replays the static neighbors of the LAG. */
    TEST_F(NbrMgrTest, LagUpReplaysStaticNeigh)
    {
        std::vector<std::string> cfg_nbr_tables = {CFG_NEIGH_TABLE_NAME};
        TestableNbrMgr nbrmgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_nbr_tables);

        markIntfReady("PortChannel4");
        addIntfPrefix("PortChannel4", "8.1.1.1/24");
        setStaticNeighConfig("PortChannel4", "8.1.1.2", "00:00:00:00:00:02");

        injectStateTableEvent(nbrmgr, STATE_LAG_TABLE_NAME, "PortChannel4", SET_COMMAND,
                              {{"oper_status", "up"}});

        ASSERT_EQ(capturedNeighborRequests.size(), 1u);
        EXPECT_EQ(capturedNeighborRequests[0].messageType, RTM_NEWNEIGH);
        EXPECT_EQ(capturedNeighborRequests[0].state, NUD_PERMANENT);
    }

    /* A port coming up replays the static neighbors of its host sub-interfaces too. */
    TEST_F(NbrMgrTest, PortUpReplaysSubInterfaceStaticNeigh)
    {
        std::vector<std::string> cfg_nbr_tables = {CFG_NEIGH_TABLE_NAME};
        TestableNbrMgr nbrmgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_nbr_tables);

        markIntfReady("Ethernet9.100");
        addIntfPrefix("Ethernet9.100", "9.1.1.1/24");
        setStaticNeighConfig("Ethernet9.100", "9.1.1.2", "00:00:00:00:00:03");

        injectStateTableEvent(nbrmgr, STATE_PORT_TABLE_NAME, "Ethernet9", SET_COMMAND,
                              {{"netdev_oper_status", "up"}});

        ASSERT_EQ(capturedNeighborRequests.size(), 1u);
        EXPECT_EQ(capturedNeighborRequests[0].messageType, RTM_NEWNEIGH);
        EXPECT_EQ(capturedNeighborRequests[0].state, NUD_PERMANENT);
    }

    /*
     * Static neighbor SET with interface ready and a matching subnet prefix
     * is programmed into the kernel as NUD_PERMANENT.
     */
    TEST_F(NbrMgrTest, SetStaticNeighApplied)
    {
        std::vector<std::string> cfg_nbr_tables = {CFG_NEIGH_TABLE_NAME};
        TestableNbrMgr nbrmgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_nbr_tables);

        markIntfReady("Vlan1000");
        addIntfPrefix("Vlan1000", "192.168.0.1/24");

        injectNeighConfigEvent(nbrmgr, "Vlan1000|192.168.0.50", SET_COMMAND,
                               {{"neigh", "AA:BB:CC:DD:EE:FF"}, {"family", "IPv4"}});

        ASSERT_EQ(capturedNeighborRequests.size(), 1u);
        EXPECT_EQ(capturedNeighborRequests[0].state, NUD_PERMANENT);
        EXPECT_EQ(capturedNeighborRequests[0].family, AF_INET);
        EXPECT_EQ(capturedNeighborRequests[0].messageType, RTM_NEWNEIGH);
        EXPECT_NE(capturedNeighborRequests[0].messageFlags & NLM_F_CREATE, 0);
        EXPECT_NE(capturedNeighborRequests[0].messageFlags & NLM_F_REPLACE, 0);
        EXPECT_NE(capturedNeighborRequests[0].messageFlags & NLM_F_ACK, 0);
        EXPECT_EQ(pendingNeighConfigTasks(nbrmgr, "Vlan1000|192.168.0.50"), 0u);
    }

    /* Without the interface state entry the SET is held, nothing is sent. */
    TEST_F(NbrMgrTest, SetHeldWhenInterfaceNotReady)
    {
        std::vector<std::string> cfg_nbr_tables = {CFG_NEIGH_TABLE_NAME};
        TestableNbrMgr nbrmgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_nbr_tables);

        addIntfPrefix("Vlan1000", "192.168.0.1/24");

        injectNeighConfigEvent(nbrmgr, "Vlan1000|192.168.0.50", SET_COMMAND,
                               {{"neigh", "AA:BB:CC:DD:EE:FF"}, {"family", "IPv4"}});

        EXPECT_TRUE(capturedNeighborRequests.empty());
        EXPECT_EQ(pendingNeighConfigTasks(nbrmgr, "Vlan1000|192.168.0.50"), 1u);
    }

    /* A subnet-mismatching neighbor IP is held back. */
    TEST_F(NbrMgrTest, SetHeldWhenNoMatchingSubnet)
    {
        std::vector<std::string> cfg_nbr_tables = {CFG_NEIGH_TABLE_NAME};
        TestableNbrMgr nbrmgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_nbr_tables);

        markIntfReady("Vlan1000");
        addIntfPrefix("Vlan1000", "10.0.0.1/24");

        injectNeighConfigEvent(nbrmgr, "Vlan1000|192.168.0.50", SET_COMMAND,
                               {{"neigh", "AA:BB:CC:DD:EE:FF"}, {"family", "IPv4"}});

        EXPECT_TRUE(capturedNeighborRequests.empty());
        EXPECT_EQ(pendingNeighConfigTasks(nbrmgr, "Vlan1000|192.168.0.50"), 1u);
    }

    /* Link-local prefixes must not back a static neighbor. */
    TEST_F(NbrMgrTest, SetHeldWhenOnlyLinkLocalSubnet)
    {
        std::vector<std::string> cfg_nbr_tables = {CFG_NEIGH_TABLE_NAME};
        TestableNbrMgr nbrmgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_nbr_tables);

        markIntfReady("Ethernet0");
        addIntfPrefix("Ethernet0", "fe80::1/64");

        injectNeighConfigEvent(nbrmgr, "Ethernet0|fe80::50", SET_COMMAND,
                               {{"neigh", "AA:BB:CC:DD:EE:FE"}, {"family", "IPv6"}});

        EXPECT_TRUE(capturedNeighborRequests.empty());
        EXPECT_EQ(pendingNeighConfigTasks(nbrmgr, "Ethernet0|fe80::50"), 1u);
    }

    /* IPv6 static neighbor on a global prefix is programmed. */
    TEST_F(NbrMgrTest, SetV6StaticNeighApplied)
    {
        std::vector<std::string> cfg_nbr_tables = {CFG_NEIGH_TABLE_NAME};
        TestableNbrMgr nbrmgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_nbr_tables);

        markIntfReady("Ethernet0");
        addIntfPrefix("Ethernet0", "fc00::1/64");

        injectNeighConfigEvent(nbrmgr, "Ethernet0|fc00::50", SET_COMMAND,
                               {{"neigh", "AA:BB:CC:DD:EE:FE"}, {"family", "IPv6"}});

        ASSERT_EQ(capturedNeighborRequests.size(), 1u);
        EXPECT_EQ(capturedNeighborRequests[0].state, NUD_PERMANENT);
        EXPECT_EQ(capturedNeighborRequests[0].family, AF_INET6);
        EXPECT_EQ(capturedNeighborRequests[0].messageType, RTM_NEWNEIGH);
    }

    /* CONFIG_DB DEL removes the kernel entry via RTM_DELNEIGH. */
    TEST_F(NbrMgrTest, DelStaticNeighSendsRtmDelneigh)
    {
        std::vector<std::string> cfg_nbr_tables = {CFG_NEIGH_TABLE_NAME};
        TestableNbrMgr nbrmgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_nbr_tables);

        markIntfReady("Vlan1000");
        addIntfPrefix("Vlan1000", "192.168.0.1/24");

        injectNeighConfigEvent(nbrmgr, "Vlan1000|192.168.0.50", DEL_COMMAND,
                               {{"neigh", "AA:BB:CC:DD:EE:FF"}, {"family", "IPv4"}});

        ASSERT_EQ(capturedNeighborRequests.size(), 1u);
        EXPECT_EQ(capturedNeighborRequests[0].messageType, RTM_DELNEIGH);
        EXPECT_EQ(capturedNeighborRequests[0].family, AF_INET);
        EXPECT_EQ(capturedNeighborRequests[0].messageFlags & NLM_F_CREATE, 0);
        EXPECT_NE(capturedNeighborRequests[0].messageFlags & NLM_F_ACK, 0);
        EXPECT_EQ(pendingNeighConfigTasks(nbrmgr, "Vlan1000|192.168.0.50"), 0u);
    }

    /* DEL for an interface that is gone skips netlink entirely. */
    TEST_F(NbrMgrTest, DelStaticNeighSkipsNetlinkWhenInterfaceGone)
    {
        std::vector<std::string> cfg_nbr_tables = {CFG_NEIGH_TABLE_NAME};
        TestableNbrMgr nbrmgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_nbr_tables);

        injectNeighConfigEvent(nbrmgr, "Vlan1000|192.168.0.50", DEL_COMMAND,
                               {{"neigh", "AA:BB:CC:DD:EE:FF"}, {"family", "IPv4"}});

        EXPECT_TRUE(capturedNeighborRequests.empty());
        EXPECT_EQ(pendingNeighConfigTasks(nbrmgr, "Vlan1000|192.168.0.50"), 0u);
    }

    /*
     * Interface IP change driven reconciliation: an effective prefix
     * appearing on the interface re-applies a configured static neighbor.
     */
    TEST_F(NbrMgrTest, StateIntfSetReappliesStaticNeigh)
    {
        std::vector<std::string> cfg_nbr_tables = {CFG_NEIGH_TABLE_NAME};
        TestableNbrMgr nbrmgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_nbr_tables);

        markIntfReady("Vlan1000");
        setStaticNeighConfig("Vlan1000", "192.168.0.50", "AA:BB:CC:DD:EE:FF");
        addIntfPrefix("Vlan1000", "192.168.0.1/24");

        injectStateIntfEvent(nbrmgr, "Vlan1000|192.168.0.1/24", SET_COMMAND);

        ASSERT_EQ(capturedNeighborRequests.size(), 1u);
        EXPECT_EQ(capturedNeighborRequests[0].messageType, RTM_NEWNEIGH);
        EXPECT_EQ(capturedNeighborRequests[0].state, NUD_PERMANENT);
        EXPECT_EQ(capturedNeighborRequests[0].family, AF_INET);
    }

    /* No subnet support yet: the interface IP change must not program. */
    TEST_F(NbrMgrTest, StateIntfSetSkipsWithoutSubnetSupport)
    {
        std::vector<std::string> cfg_nbr_tables = {CFG_NEIGH_TABLE_NAME};
        TestableNbrMgr nbrmgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_nbr_tables);

        markIntfReady("Vlan1000");
        setStaticNeighConfig("Vlan1000", "192.168.0.50", "AA:BB:CC:DD:EE:FF");
        addIntfPrefix("Vlan1000", "10.0.0.1/24");

        injectStateIntfEvent(nbrmgr, "Vlan1000|10.0.0.1/24", SET_COMMAND);

        EXPECT_TRUE(capturedNeighborRequests.empty());
    }

    /*
     * Interface IP removal withdraws the static neighbor that lost its
     * subnet support.
     */
    TEST_F(NbrMgrTest, StateIntfDelWithdrawsStaticNeigh)
    {
        std::vector<std::string> cfg_nbr_tables = {CFG_NEIGH_TABLE_NAME};
        TestableNbrMgr nbrmgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_nbr_tables);

        markIntfReady("Vlan1000");
        setStaticNeighConfig("Vlan1000", "192.168.0.50", "AA:BB:CC:DD:EE:FF");
        addIntfPrefix("Vlan1000", "192.168.0.1/24");
        removeIntfPrefix("Vlan1000", "192.168.0.1/24");

        injectStateIntfEvent(nbrmgr, "Vlan1000|192.168.0.1/24", DEL_COMMAND);

        ASSERT_EQ(capturedNeighborRequests.size(), 1u);
        EXPECT_EQ(capturedNeighborRequests[0].messageType, RTM_DELNEIGH);
        EXPECT_EQ(capturedNeighborRequests[0].family, AF_INET);
    }

    /* Another effective prefix on the interface still backs the neighbor. */
    TEST_F(NbrMgrTest, StateIntfDelKeepsNeighWithOtherSubnetSupport)
    {
        std::vector<std::string> cfg_nbr_tables = {CFG_NEIGH_TABLE_NAME};
        TestableNbrMgr nbrmgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_nbr_tables);

        markIntfReady("Vlan1000");
        setStaticNeighConfig("Vlan1000", "192.168.0.50", "AA:BB:CC:DD:EE:FF");
        addIntfPrefix("Vlan1000", "192.168.0.1/24");
        addIntfPrefix("Vlan1000", "192.168.0.2/24");
        removeIntfPrefix("Vlan1000", "192.168.0.1/24");

        injectStateIntfEvent(nbrmgr, "Vlan1000|192.168.0.1/24", DEL_COMMAND);

        EXPECT_TRUE(capturedNeighborRequests.empty());
    }

    /* With the config removed, interface IP changes must not act on it. */
    TEST_F(NbrMgrTest, StateIntfDelSkipsWhenConfigRemoved)
    {
        std::vector<std::string> cfg_nbr_tables = {CFG_NEIGH_TABLE_NAME};
        TestableNbrMgr nbrmgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_nbr_tables);

        markIntfReady("Vlan1000");
        removeIntfPrefix("Vlan1000", "192.168.0.1/24");

        injectStateIntfEvent(nbrmgr, "Vlan1000|192.168.0.1/24", DEL_COMMAND);

        EXPECT_TRUE(capturedNeighborRequests.empty());
    }

    /*
     * One doTask round carrying several interface IP events (initial dump,
     * multiple IPs moving at once) must re-apply a static entry only once.
     */
    TEST_F(NbrMgrTest, StateIntfBatchDeduplicatesReapply)
    {
        std::vector<std::string> cfg_nbr_tables = {CFG_NEIGH_TABLE_NAME};
        TestableNbrMgr nbrmgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_nbr_tables);

        markIntfReady("Vlan1000");
        setStaticNeighConfig("Vlan1000", "192.168.0.50", "AA:BB:CC:DD:EE:FF");
        addIntfPrefix("Vlan1000", "192.168.0.1/24");
        addIntfPrefix("Vlan1000", "192.168.0.2/24");

        auto executor = nbrmgr.getExecutor(STATE_INTERFACE_TABLE_NAME);
        ASSERT_NE(executor, nullptr);
        auto consumer = dynamic_cast<Consumer *>(executor);
        ASSERT_NE(consumer, nullptr);

        swss::KeyOpFieldsValuesTuple kco1;
        kfvKey(kco1) = "Vlan1000|192.168.0.1/24";
        kfvOp(kco1) = SET_COMMAND;
        consumer->m_toSync.erase("Vlan1000|192.168.0.1/24");
        consumer->m_toSync.emplace("Vlan1000|192.168.0.1/24", kco1);

        swss::KeyOpFieldsValuesTuple kco2;
        kfvKey(kco2) = "Vlan1000|192.168.0.2/24";
        kfvOp(kco2) = SET_COMMAND;
        consumer->m_toSync.erase("Vlan1000|192.168.0.2/24");
        consumer->m_toSync.emplace("Vlan1000|192.168.0.2/24", kco2);

        nbrmgr.doTask(*consumer);

        ASSERT_EQ(capturedNeighborRequests.size(), 1u);
        EXPECT_EQ(capturedNeighborRequests[0].messageType, RTM_NEWNEIGH);
        EXPECT_EQ(capturedNeighborRequests[0].state, NUD_PERMANENT);
    }
}
