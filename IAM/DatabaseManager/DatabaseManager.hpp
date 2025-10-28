#ifndef IAM_DB_MANAGER_HPP
#define IAM_DB_MANAGER_HPP

#include "../../Util/util.hpp"

namespace IAM
{
    namespace Server
    {
        namespace Database
        {
            namespace Structs
            {
                struct UserInfo
                {
                    std::string UserId;
                    std::string UserName;
                };

                struct TicketInfo
                {
                    std::string UserId;

                    std::string Ticket;

                    unsigned long long Start_Timestamp_Server;
                    unsigned long long Timeout_Timestamp_Server; // 티겟을 필요로하는 API를 호출하면 갱신됨
                };
            }

            class IAMDatabase
            {
                public:
                    IAMDatabase(std::string SqliteDir = "./IAM/DatabaseManager/DBs")
                    :SqliteDir(SqliteDir)
                    {
                        if(this->SqliteDir.back() == '/')
                            this->SqliteDir.pop_back();

                        // 테이블 없을 때 생성 (초기화 작업)

                        // DB 경로 생성
                        std::string Users_Table_DB_Name = this->SqliteDir + "/" + "IAM_USERS.db";                       //등록된 유저 정보
                        std::string Permissions_Table_DB_Name = this->SqliteDir + "/" + "IAM_PERMISSIONS.db";           //등록된 유저의 권한 정보
                        std::string RestAPI_EVENTS_Table_DB_Name = this->SqliteDir + "/" + "IAM_RESTAPI_EVENTS.db";     //RESTAPI 에 대한 실시간 활동 이벤트 등록
                        std::string Users_EVENTS_Table_DB_Name = this->SqliteDir + "/" + "IAM_USER_BEHAVIOR.db";      //유저 활동에 대한 실시간 활동 이벤트 등록
                        std::string Users_TICKETS_Table_DB_Name = this->SqliteDir + "/" + "IAM_TICKETS.db";      //유저 활동에 대한 실시간 활동 이벤트 등록
                        
                        // Instances
                        this->Users = std::make_unique<IAM::Util::Sqlite::SqliteManager>(Users_Table_DB_Name);
                        this->Permissions = std::make_unique<IAM::Util::Sqlite::SqliteManager>(Permissions_Table_DB_Name);
                        this->IAM_RESTAPI_EVENTS = std::make_unique<IAM::Util::Sqlite::SqliteManager>(RestAPI_EVENTS_Table_DB_Name);
                        this->IAM_USERS_EVENTS = std::make_unique<IAM::Util::Sqlite::SqliteManager>(Users_EVENTS_Table_DB_Name);
                        this->IAM_TICKETS = std::make_unique<IAM::Util::Sqlite::SqliteManager>(Users_TICKETS_Table_DB_Name);
                        

                        // 1. 유저 정보를 담는 테이블
                        std::string Users_Table_Create_Execute = fmt::format(R"(
                            CREATE TABLE IF NOT EXISTS users (
                                userid TEXT PRIMARY KEY,
                                userpw TEXT NOT NULL,
                                username TEXT NOT NULL,

                                created_timestamp TEXT NOT NULL,
                                created_timestamp_nano INT NOT NULL
                            );
                        )");

                        // 2. 유저 권한 정보를 담는 테이블 
                        std::string Permissions_Table_Create_Execute = fmt::format(R"(
                            CREATE TABLE IF NOT EXISTS permissions (
                                userid TEXT NOT NULL,
                                timestamp TEXT NOT NULL,
                                timestamp_nano INT NOT NULL,
                                allow_method TEXT NOT NULL,
                                permission TEXT NOT NULL
                            );
                        )");
                        
                        // 3. 실시간 IAM API 활동 로그
                        std::string IAM_API_EVENTS_Table_Create_Execute = fmt::format(R"(
                            CREATE TABLE IF NOT EXISTS events (
                                
                                action TEXT NOT NULL,
                                action_description TEXT,
                                timestamp TEXT NOT NULL,
                                timestamp_nano INT NOT NULL

                            );
                        )");

                        // 4. 실시간 IAM USER 활동 로그
                        // * type은 "logon" or "logoff" or "ipv4" or "agentid" 중 하나
                        // * requester는 "ndr", "edr", "edr-agent-...", "ndr-sensor-..." 등 이 API를 호출한 자를 나타냄
                        std::string IAM_USER_EVENTS_Table_Create_Execute = fmt::format(R"(
                            CREATE TABLE IF NOT EXISTS user_events (
                                
                                userid TEXT NOT NULL,
                                type TEXT NOT NULL,
                                requester TEST NOT NULL,

                                agent_id TEXT,
                                ipv4 TEXT,

                                timestamp TEXT NOT NULL,
                                timestamp_nano INT NOT NULL

                            );
                        )");

                        // 5. 유저 로그인 (로그아웃은 타임아웃제) 티켓
                        // "type" 칼럼은 "new"(신규발급) 또는 "update"(업데이트/갱신) 중 하나
                        std::string IAM_TICKET_Table_Create_Execute = fmt::format(R"(
                            CREATE TABLE IF NOT EXISTS user_tickets (
                                
                                userid TEXT NOT NULL,
                                ticket TEXT NOT NULL,
                                start_timestamp_nano INT NOT NULL,
                                timeout_timestamp_nano INT NOT NULL,
                                type TEXT NOT NULL

                            );
                        )");

                        // create Tables
                        this->Users->Execute(Users_Table_Create_Execute);
                        this->Permissions->Execute(Permissions_Table_Create_Execute);
                        this->IAM_RESTAPI_EVENTS->Execute(IAM_API_EVENTS_Table_Create_Execute);
                        this->IAM_USERS_EVENTS->Execute(IAM_USER_EVENTS_Table_Create_Execute);
                        this->IAM_TICKETS->Execute(IAM_TICKET_Table_Create_Execute);
                        
                    }
                    
                    ~IAMDatabase() = default;

                    // 1. users 

                    // 1-A Insert
                    bool Insert_User(
                        std::string userid,
                        std::string userpw_sha256,
                        std::string username,
                        IAM::Util::timestamp::TimestampSturct Now_Timestamp
                    )
                    {
                        std::string InsertCmd = fmt::format(R"(
                            INSERT INTO users (userid, userpw, username, created_timestamp, created_timestamp_nano) 
                            VALUES ( '{}', '{}', '{}', '{}', {} );
                        )", userid, userpw_sha256, username, Now_Timestamp.ISO, Now_Timestamp.nano );
                        
                        return Users->Execute(InsertCmd);
                    }
                    // 1-A valid_check
                    bool User_valid_check(
                        std::string userid
                    )
                    {
                        std::string QueryCmd = fmt::format(R"(
                            SELECT userid FROM users WHERE userid = '{}';
                        )", userid);
                        
                        nlohmann::json::array_t results;
                        if( Users->Query(QueryCmd, results) )
                        {
                            if(results.empty())
                                return false;
                            else
                                return true;
                        }
                        else
                            return false;
                    }
                    bool User_valid_check__with_pw(
                        std::string userid,
                        std::string userpw
                    )
                    {
                        std::string QueryCmd = fmt::format(R"(
                            SELECT userid FROM users WHERE userid = '{}' AND userpw = '{}';
                        )", userid, userpw);
                        
                        nlohmann::json::array_t results;
                        if( Users->Query(QueryCmd, results) )
                        {
                            if(results.empty())
                                return false;
                            else
                                return true;
                        }
                        else
                            return false;
                    }

                    // 2. IAM USER EVENT


                    // 2-A. Set "Logon"
                    bool Insert_User_Event_Logon(
                        std::string userid,
                        std::string requester,
                        IAM::Util::timestamp::TimestampSturct Now_Timestamp
                    )
                    {
                        std::string InsertCmd = fmt::format(R"(
                            INSERT INTO user_events (userid, requester, type, agent_id, ipv4, timestamp, timestamp_nano) 
                            VALUES ( '{}', '{}', 'logon', NULL, NULL, '{}', {} );
                        )", userid, requester, Now_Timestamp.ISO, Now_Timestamp.nano );
                        
                        return Users->Execute(InsertCmd);
                    }
                    // 2-B. Set "Logoff"
                    bool Insert_User_Event_Logoff(
                        std::string userid,
                        std::string requester,
                        IAM::Util::timestamp::TimestampSturct Now_Timestamp
                    )
                    {
                        std::string InsertCmd = fmt::format(R"(
                            INSERT INTO user_events (userid, requester, type, agent_id, ipv4, timestamp, timestamp_nano) 
                            VALUES ( '{}', '{}', 'logoff', NULL, NULL, '{}', {} );
                        )", userid, requester, Now_Timestamp.ISO, Now_Timestamp.nano );
                        
                        return Users->Execute(InsertCmd);
                    }
                    // 2-C. Set "agent_id"
                    bool Insert_User_Event_AgentId(
                        std::string userid,
                        std::string requester,
                        std::string agent_id,
                        IAM::Util::timestamp::TimestampSturct Now_Timestamp
                    )
                    {
                        std::string InsertCmd = fmt::format(R"(
                            INSERT INTO user_events (userid, requester, type, agent_id, ipv4, timestamp, timestamp_nano) 
                            VALUES ( '{}', '{}', 'agent_id', '{}', NULL, '{}', {} );
                        )", userid, requester, agent_id, Now_Timestamp.ISO, Now_Timestamp.nano );
                        
                        return Users->Execute(InsertCmd);
                    }
                    // 2-D. Set "ipv4"
                    bool Insert_User_Event_Ipv4(
                        std::string userid,
                        std::string requester,
                        std::string Ipv4,
                        IAM::Util::timestamp::TimestampSturct Now_Timestamp
                    )
                    {
                        std::string InsertCmd = fmt::format(R"(
                            INSERT INTO user_events (userid, requester, type, agent_id, ipv4, timestamp, timestamp_nano) 
                            VALUES ( '{}', '{}', 'ipv4', NULL, '{}', '{}', {} );
                        )", userid, requester, Ipv4, Now_Timestamp.ISO, Now_Timestamp.nano );
                        
                        return Users->Execute(InsertCmd);
                    }
                    // 2-E. is_now_login? check
                    bool Is_Now_Login_User(
                        std::string userid
                    )
                    {
                        std::string QueryCmd_Logon = fmt::format(R"(
                            SELECT timestamp_nano FROM user_events WHERE userid = '{}' AND type = 'logon' ORDER BY timestamp_nano DESC LIMIT 1;
                        )", userid);
                        std::string QueryCmd_Logoff = fmt::format(R"(
                            SELECT timestamp_nano FROM user_events WHERE userid = '{}' AND type = 'logoff' ORDER BY timestamp_nano DESC LIMIT 1;
                        )", userid);
                        
                        // 1. Logon 체크
                        // 2. Logoff 체크
                        // 3. (1) , (2) 모두 만족시, 둘 nano Timestamp diff 체크 -> logoff가 더 수가크면 로그 오프중

                        nlohmann::json::array_t logonResults;
                        nlohmann::json::array_t logoffResults;

                        unsigned long long lastLogonNano = 0;
                        unsigned long long lastLogoffNano = 0;

                        // 쿼리 실행
                        if (IAM_USERS_EVENTS->Query(QueryCmd_Logon, logonResults))
                        {
                            if (!logonResults.empty())
                                lastLogonNano = logonResults[0].value("timestamp_nano", 0ULL);
                        }

                        if (IAM_USERS_EVENTS->Query(QueryCmd_Logoff, logoffResults))
                        {
                            if (!logoffResults.empty())
                                lastLogoffNano = logoffResults[0].value("timestamp_nano", 0ULL);
                        }

                        // 판단 로직
                        if (lastLogonNano == 0 && lastLogoffNano == 0)
                            return false; // 이벤트 없음 → 로그인 아님

                        if (lastLogonNano > lastLogoffNano)
                            return true;  // logon이 더 최근 → 로그인 상태

                        return false;     // logoff가 더 최근 or 동일 → 로그오프 상태
                    }

                    // 2-F. is_now_logoff? check (skip)
                    // 2-G. get_userinfo_BY_agent_id
                    bool Get_userinfo_BY_agent_id(
                        std::string agent_id,
                        Structs::UserInfo& output
                    )
                    {
                        std::string QueryCmd_UserId = fmt::format(R"(
                                SELECT userid 
                                FROM user_events 
                                WHERE agent_id = '{}' 
                                ORDER BY timestamp_nano DESC 
                                LIMIT 1;
                        )", agent_id);

                        nlohmann::json::array_t results_userid;
                        if (!IAM_USERS_EVENTS->Query(QueryCmd_UserId, results_userid) || results_userid.empty())
                            return false;

                        std::string userid = results_userid[0].value("userid", "");
                        if (userid.empty())
                            return false;

                        // 2️⃣ userid 로 username 조회
                        std::string QueryCmd_UserInfo = fmt::format(R"(
                            SELECT userid, username 
                            FROM users 
                            WHERE userid = '{}';
                        )", userid);

                        nlohmann::json::array_t results_userinfo;
                        if (!Users->Query(QueryCmd_UserInfo, results_userinfo) || results_userinfo.empty())
                            return false;

                        // 3️⃣ 결과를 구조체에 담기
                        output.UserId = results_userinfo[0].value("userid", "");
                        output.UserName = results_userinfo[0].value("username", "");

                        return true;
                    }
                    
                    // 2-H. get_userinfo_BY_ipv4
                    bool Get_userinfo_BY_ipv4(
                        std::string ipv4,
                        Structs::UserInfo& output
                    )
                    {
                        std::string QueryCmd_UserId = fmt::format(R"(
                                SELECT userid 
                                FROM user_events 
                                WHERE ipv4 = '{}' 
                                ORDER BY timestamp_nano DESC 
                                LIMIT 1;
                        )", ipv4);

                        nlohmann::json::array_t results_userid;
                        if (!IAM_USERS_EVENTS->Query(QueryCmd_UserId, results_userid) || results_userid.empty())
                            return false;

                        std::string userid = results_userid[0].value("userid", "");
                        if (userid.empty())
                            return false;

                        // 2️⃣ userid 로 username 조회
                        std::string QueryCmd_UserInfo = fmt::format(R"(
                            SELECT userid, username 
                            FROM users 
                            WHERE userid = '{}';
                        )", userid);

                        nlohmann::json::array_t results_userinfo;
                        if (!Users->Query(QueryCmd_UserInfo, results_userinfo) || results_userinfo.empty())
                            return false;

                        // 3️⃣ 결과를 구조체에 담기
                        output.UserId = results_userinfo[0].value("userid", "");
                        output.UserName = results_userinfo[0].value("username", "");

                        return true;
                    }

                    // 3. Ticket
                    // 3-A. Generate-Ticket
                    bool Generate_Ticket(std::string userid, std::string userpw, Structs::TicketInfo& output_ticket)
                    {
                        // 0. 유저 검증
                        if(!User_valid_check__with_pw(userid, userpw))
                            return false;

                        unsigned long long TicketNumber = TicketExclusiveNum.load();
                        if(TicketNumber == (unsigned long long)0xFFFFFFFFFFFFFFFF)
                        {
                            TicketExclusiveNum.store(0);
                        }
                        TicketExclusiveNum.fetch_add(1);

                        std::string _ticket = IAM::Util::Base64::base64_encode( std::to_string(TicketNumber) + userid + userpw + std::to_string( IAM::Util::timestamp::Get_Real_Timestamp() ) );
                        if(_ticket.empty())
                            return false;
                        
                        // 1. 동일한 ticket이 있는 지 검토
                        std::string QueryCmd_Ticket = fmt::format(R"(
                            SELECT * 
                            FROM user_tickets 
                            WHERE ticket = '{}';
                        )", _ticket);

                        nlohmann::json::array_t result;
                        if (!IAM_TICKETS->Query(QueryCmd_Ticket, result) || !result.empty())
                            return false;

                        // 2. 없으면 추가 "type" -> "new"
                        unsigned long long StartTimestamp = IAM::Util::timestamp::Get_Real_Timestamp();
                        unsigned long long TimeoutTimestamp = StartTimestamp + IAM_TICKET_TIMEOUT_DEFAULT_NANO_SEC__epoch;

                        std::string InsertCmd = fmt::format(R"(
                            INSERT INTO user_tickets (userid, ticket, type, start_timestamp_nano, timeout_timestamp_nano) 
                            VALUES ( '{}', '{}', 'new', {}, {} );
                        )", userid, _ticket, StartTimestamp, TimeoutTimestamp );

                        if( !IAM_TICKETS->Execute(InsertCmd) )
                            return false;
                        

                        output_ticket = Structs::TicketInfo{
                            .UserId = userid,
                            .Ticket = _ticket,
                            .Start_Timestamp_Server = StartTimestamp,
                            .Timeout_Timestamp_Server = TimeoutTimestamp
                        };

                        return true;
                    }

                    // 3-B. Check-Ticket
                    bool Is_valid_ticket(std::string Ticket, Structs::TicketInfo* opt_output_info)
                    {
                        std::string QueryCmd = fmt::format(R"(
                            SELECT *
                            FROM user_tickets
                            WHERE ticket = '{}'
                            ORDER BY timeout_timestamp_nano DESC
                            LIMIT 1;
                        )", Ticket);

                        nlohmann::json::array_t result_timeout;
                        if (!IAM_TICKETS->Query(QueryCmd, result_timeout) || result_timeout.empty())
                            return false; // 해당 티켓은 애초에 발급 이력이 없다.
                        
                        // timeout 체ㅋ
                        auto Ticket_Saved_Timeout_Timestamp = result_timeout[0]["timeout_timestamp_nano"].get<unsigned long long>();
                        
                        if(opt_output_info)
                            *opt_output_info = Structs::TicketInfo{
                                .UserId = result_timeout[0]["userid"].get<std::string>(),
                                .Ticket = result_timeout[0]["ticket"].get<std::string>(),
                                .Start_Timestamp_Server = result_timeout[0]["start_timestamp_nano"].get<unsigned long long>(),
                                .Timeout_Timestamp_Server = Ticket_Saved_Timeout_Timestamp
                            };

                        if( Ticket_Saved_Timeout_Timestamp < IAM::Util::timestamp::Get_Real_Timestamp() )
                            return false; // 만료. Expired

                        return true;
                    }

                    // 3-C Update-ticket
                    bool Update_ticket(std::string Ticket, Structs::TicketInfo& info)
                    {

                        // 단, valid된 상태에서만 가능
                        if(!Is_valid_ticket(Ticket, &info) )
                            return false;
                        
                        // 갱신
                        auto ticket____timeout_timestamp = info.Timeout_Timestamp_Server + IAM_TICKET_TIMEOUT_DEFAULT_NANO_SEC__epoch;

                        // Update 행 추가
                        std::string InsertCmd = fmt::format(R"(
                            INSERT INTO user_tickets (userid, ticket, type, start_timestamp_nano, timeout_timestamp_nano) 
                            VALUES ( '{}', '{}', 'update', {}, {} );
                        )", info.UserId, Ticket, info.Start_Timestamp_Server, ticket____timeout_timestamp );

                        
                        return IAM_TICKETS->Execute(InsertCmd);
                    }

                    
                private:
                    std::string SqliteDir;

                    std::unique_ptr<IAM::Util::Sqlite::SqliteManager> Users;        // 유저 정보
                    std::unique_ptr<IAM::Util::Sqlite::SqliteManager> Permissions;  // 유저 권한 정보
                    std::unique_ptr<IAM::Util::Sqlite::SqliteManager> IAM_RESTAPI_EVENTS;   // IAM RestAPI 활동 정보 ( API 요청자 )
                    std::unique_ptr<IAM::Util::Sqlite::SqliteManager> IAM_USERS_EVENTS;   // IAM 유저 활동 정보
                    std::unique_ptr<IAM::Util::Sqlite::SqliteManager> IAM_TICKETS;   // IAM 유저 활동 정보
                    std::atomic<unsigned long long> TicketExclusiveNum{0}; // 임의의 번호. 동시성이 깨져도 상관은 크게 없음


                    // 1 day  = 24 * 60 * 60 * 1_000_000_000 ns = 86_400_000_000_000_000 ns
                    // 15 days = 15 * 86_400_000_000_000_000 ns = 1_296_000_000_000_000_000 ns
                    unsigned long long IAM_TICKET_TIMEOUT_DEFAULT_NANO_SEC__epoch = 15ULL * 24 * 60 * 60 * 1'000'000'000ULL;
            };
        }
    }
}

#endif