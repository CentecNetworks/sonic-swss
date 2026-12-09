#include <vector>
#include <cerrno>
#include <cstring>

#include "dbconnector.h"
#include "select.h"
#include "schema.h"
#include "switchmgr.h"
#include "warm_restart.h"

using namespace std;
using namespace swss;

/* select() function timeout retry time, in millisecond */
#define SELECT_TIMEOUT 1000

int main(int argc, char **argv)
{
    Logger::linkToDbNative("switchmgrd");

    SWSS_LOG_NOTICE("--- Starting Switchmgrd ---");

    try
    {
        vector<string> cfgSwitchTables = {
            CFG_SWITCH_TABLE_NAME
        };

        DBConnector cfgDb("CONFIG_DB", 0);
        DBConnector appDb("APPL_DB", 0);

        WarmStart::initialize("switchmgrd", "swss");
        WarmStart::checkWarmStart("switchmgrd", "swss");

        SwitchMgr switchmgr(&cfgDb, &appDb, cfgSwitchTables);

        std::vector<Orch *> cfgOrchList = {&switchmgr};

        swss::Select s;
        for (Orch *o : cfgOrchList)
        {
            s.addSelectables(o->getSelectables());
        }

        SWSS_LOG_NOTICE("starting main loop");
        while (true)
        {
            Selectable *sel;
            int ret;

            ret = s.select(&sel, SELECT_TIMEOUT);
            if (ret == Select::ERROR)
            {
                SWSS_LOG_NOTICE("Error: %s!", strerror(errno));
                continue;
            }
            if (ret == Select::TIMEOUT)
            {
                switchmgr.doTask();
                continue;
            }

            auto *c = (Executor *)sel;
            c->execute();
        }
    }
    catch(const std::exception &e)
    {
        SWSS_LOG_ERROR("Runtime error: %s", e.what());
    }
    return -1;
}
