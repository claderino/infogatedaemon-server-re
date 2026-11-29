// InfoGate reconstruction: channel managers and packet handlers for all four ports.
#pragma once
#include "../BloodLib/Channel.h"
#include "InfoGateDaemon.h"

namespace infogate {

class ClientMgr : public blood::ChannelManager {
public:
    bool OnAccept(blood::Session* s) override;
    void OnClose(blood::Session* s) override;
    bool PacketHandler(blood::Session* s, blood::Packet* p) override;
};

class ManageMgr : public blood::ChannelManager {
public:
    bool OnAccept(blood::Session* s) override;
    void OnClose(blood::Session* s) override;
    bool PacketHandler(blood::Session* s, blood::Packet* p) override;
};

class LobbyMgr : public blood::ChannelManager {
public:
    bool OnConnect(blood::Session* s) override;
    void OnClose(blood::Session* s) override;
    bool PacketHandler(blood::Session* s, blood::Packet* p) override;
};

class RankingMgr : public blood::ChannelManager {
public:
    bool OnConnect(blood::Session* s) override;
    void OnClose(blood::Session* s) override;
    bool PacketHandler(blood::Session* s, blood::Packet* p) override;
};

// Outgoing hello composers (called from OnConnect).
void SendLobbyHello(blood::Session* s);
void SendRankingHello(blood::Session* s);

} // namespace infogate
