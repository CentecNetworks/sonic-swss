#pragma once

#include "dbconnector.h"
#include "producerstatetable.h"
#include "orch.h"

#include <set>
#include <string>
#include <vector>

namespace swss {

class SwitchMgr : public Orch
{
public:
    SwitchMgr(DBConnector *cfgDb, DBConnector *appDb, const std::vector<std::string> &tableNames);
    using Orch::doTask;

private:
    void doTask(Consumer &consumer);

    bool doSwitchFdbAgingTimeTask(const KeyOpFieldsValuesTuple &t);
    void restoreDefaultAgingTime(const std::string &key);

    ProducerStateTable m_appSwitchTable;

    // CONFIG_DB keys for which this daemon has written fdb_aging_time
    std::set<std::string> m_agingTimeKeys;
};

}
