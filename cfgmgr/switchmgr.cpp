#include "converter.h"
#include "logger.h"
#include "schema.h"
#include "switchmgr.h"

using namespace std;
using namespace swss;

// Matches the switch.json.j2 template default
#define SWITCH_FDB_AGING_TIME_DEFAULT 600

// fdb_aging_time field name in CONFIG_DB SWITCH|switch and APPL_DB SWITCH_TABLE|switch.
#define SWITCH_FDB_AGING_TIME_FIELD "fdb_aging_time"

// The only SWITCH table key managed by this daemon.
#define SWITCH_TABLE_DEFAULT_KEY "switch"

SwitchMgr::SwitchMgr(DBConnector *cfgDb, DBConnector *appDb, const std::vector<std::string> &tableNames) :
        Orch(cfgDb, tableNames),
        m_appSwitchTable(appDb, APP_SWITCH_TABLE_NAME)
{
    SWSS_LOG_ENTER();
}

void SwitchMgr::restoreDefaultAgingTime(const std::string &key)
{
    SWSS_LOG_NOTICE("%s deleted in %s|%s, restore default %d",
                    SWITCH_FDB_AGING_TIME_FIELD, CFG_SWITCH_TABLE_NAME,
                    key.c_str(), SWITCH_FDB_AGING_TIME_DEFAULT);
    m_appSwitchTable.set(key,
                         { { SWITCH_FDB_AGING_TIME_FIELD, to_string(SWITCH_FDB_AGING_TIME_DEFAULT) } });
}

bool SwitchMgr::doSwitchFdbAgingTimeTask(const KeyOpFieldsValuesTuple &t)
{
    SWSS_LOG_ENTER();

    const std::string &key = kfvKey(t);

    if (key != SWITCH_TABLE_DEFAULT_KEY)
    {
        SWSS_LOG_ERROR("Unexpected key %s|%s, ignore", CFG_SWITCH_TABLE_NAME, key.c_str());
        return true;
    }

    bool found = false;

    for (const auto &fv : kfvFieldsValues(t))
    {
        const std::string &field = fvField(fv);
        const std::string &value = fvValue(fv);

        if (field != SWITCH_FDB_AGING_TIME_FIELD)
        {
            continue;
        }

        found = true;

        try
        {
            // Validate the value only; the original string is passed through.
            to_uint<uint32_t>(value);
        }
        catch (const std::exception &e)
        {
            SWSS_LOG_ERROR("Invalid value %s for %s in %s|%s: %s",
                           value.c_str(), field.c_str(),
                           CFG_SWITCH_TABLE_NAME, key.c_str(), e.what());
            continue;
        }

        m_appSwitchTable.set(key, { { field, value } });
        m_agingTimeKeys.insert(key);

        SWSS_LOG_INFO("Set %s to %s in %s|%s",
                      field.c_str(), value.c_str(), APP_SWITCH_TABLE_NAME, key.c_str());
    }

    if (!found)
    {
        // restore the default when this daemon has written the field before.
        auto tracked = m_agingTimeKeys.find(key);
        if (tracked != m_agingTimeKeys.end())
        {
            restoreDefaultAgingTime(key);
            m_agingTimeKeys.erase(tracked);
        }
    }

    return true;
}

void SwitchMgr::doTask(Consumer &consumer)
{
    SWSS_LOG_ENTER();

    auto it = consumer.m_toSync.begin();
    while (it != consumer.m_toSync.end())
    {
        bool task_result = true;

        KeyOpFieldsValuesTuple t = it->second;
        const std::string &op = kfvOp(t);

        if (op == SET_COMMAND)
        {
            task_result = doSwitchFdbAgingTimeTask(t);
        }
        else if (op == DEL_COMMAND)
        {
            const std::string &key = kfvKey(t);

            if (key != SWITCH_TABLE_DEFAULT_KEY)
            {
                SWSS_LOG_ERROR("Unexpected key %s|%s, ignore", CFG_SWITCH_TABLE_NAME, key.c_str());
            }
            else
            {
                // Restore the default in APPL_DB
                restoreDefaultAgingTime(key);
                m_agingTimeKeys.erase(key);
            }
        }
        else
        {
            SWSS_LOG_ERROR("Unknown operation type %s", op.c_str());
        }

        if (task_result)
        {
            it = consumer.m_toSync.erase(it);
        }
        else
        {
            SWSS_LOG_ERROR("Failed to process task, retrying");
            break;
        }
    }
}
