//------------------------------------------------------------------------------
// arp2hostd.cpp -- ARP2HOST daemon main: signals, startup snapshot, select loop
//------------------------------------------------------------------------------

#include <signal.h>
#include <unistd.h>

#include <vector>

#include "arp2host.h"
#include "logger.h"
#include "select.h"

using namespace std;
using namespace swss;

static volatile sig_atomic_t g_arp2host_shutdown = 0;

static void handleSignal(int)
{
    g_arp2host_shutdown = 1;
}

int main(int argc, char **argv)
{
    (void)argc;
    (void)argv;

    Logger::linkToDbNative("arp2hostd");

    signal(SIGINT, handleSignal);
    signal(SIGTERM, handleSignal);

    Arp2Host daemon;

    daemon.buildStartupSnapshot();

    swss::Select selector;
    vector<Selectable *> selectables;
    daemon.getSelectables(selectables);
    for (Selectable *sel : selectables)
    {
        selector.addSelectable(sel);
    }

    while (!g_arp2host_shutdown)
    {
        Selectable *sel = nullptr;
        int ret = selector.select(&sel, 1000, true);
        if (ret == Select::OBJECT && sel != nullptr)
        {
            daemon.onSelectableEvent(sel);
        }
        else if (ret == Select::ERROR)
        {
            SWSS_LOG_ERROR("ARP2HOST: select error, retrying");
            usleep(1000 * 1000);
        }
        else if (ret == Select::SIGNALINT)
        {
            if (g_arp2host_shutdown)
            {
                break;
            }
        }
    }

    // Withdraw all published routes on exit
    daemon.fullCleanup();
    daemon.shutdown();
    return 0;
}
