#pragma once

#include <string>

namespace p2pool {

/** Результат разбора поля USER в mining.authorize (как в Python p2pool / общепринятый stratum). */
struct StratumUserSplit {
    std::string full;           // как прислал майнер
    std::string address_base;   // для ссылок explorer / идентификация выплат
    std::string worker_label;   // после первой «.»; может быть «1», «rig1», «a.b»
};

/**
 * Отделяет имя воркера от адреса: «bc1q....rig», «1xxx.worker», «bitcoincash:q....1».
 * В корректных адресах BTC/BCH/LTC/DGB/DASH точек внутри адреса нет — берём первую «.».
 */
StratumUserSplit splitStratumUser(const std::string& user);

} // namespace p2pool
