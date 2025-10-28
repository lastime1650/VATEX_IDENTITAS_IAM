
#include "IAM/IAMServer.hpp"


#include "Util/util.hpp"


bool set_fail_response(std::string reason, httplib::Response& res)
{
    json body = {
        {"status", false},
        {"fail_reason", reason}
    };

    res.set_content(body.dump(), "application/json");

    return true;
}
bool set_success_response(json output, httplib::Response& res)
{
    json body = {
        {"status", true},
        {"output", output}
    };

    res.set_content(body.dump(), "application/json");

    return true;
}

// 추후 커버로스형태로 ID/PW 안전 송수신 활용


int main()
{
    /*
        Functions
        
        1. 사용자 신원 인증 + Mappign
        2. 사용자 관리 ( 사용자 단위만 일단 진행 ) (EDR,NDR등의 차단 기능이 구현되면 구현시작.)
    */
    IAM::Server::IAMServer IneternalLogics;
    
    /*
        RestAPI 기능으로 Opening
    */

    httplib::SSLServer APIsvr(
        "./SSL_KEYs/server.crt",    // cert
        "./SSL_KEYs/server.key"     // private
    );

    //httplib::Server APIsvr;
    std::string APIsvr_IP = "0.0.0.0";
    unsigned long APIsvr_PORT = 9909;

    // IAM 회원 추가
    APIsvr.Post(
        "/api/solution/iam/add/user",
        [&IneternalLogics](const httplib::Request& req, httplib::Response& res)
        {
            /*
                {
                    "userid" : "IDASdasd",
                    "userpw" : "sha256_pw",
                    "username" : "A_Client"
                }
            */
            std::string userid;
            std::string userpw;
            std::string username;


            
            json RequestBody;
            std::string fail_reason;
            json success_result_output;

            try{
                RequestBody = json::parse(req.body);

                if( !( RequestBody.contains("userid") && RequestBody.contains("userpw") && RequestBody.contains("username") ) )
                {
                    fail_reason = "No required keys";
                    goto FAIL;
                }

                userid = RequestBody["userid"].get<std::string>();
                userpw = RequestBody["userpw"].get<std::string>();
                username = RequestBody["username"].get<std::string>();
                
            } catch ( std::exception& e)
            {
                fail_reason = "Can't Parse to JSON";
                goto FAIL;
            }
            
            if( !IneternalLogics.DatabaseManager.Insert_User(
                userid,
                userpw,
                username,
                IAM::Util::timestamp::GetNowTime()
            ) )
            {
                fail_reason = "Can't Insert That User Info";
                goto FAIL;
            }
            else
            {
                success_result_output = {}; // 없음. status 가 true면 성공
            }

            SUCCESS:
            {
                set_success_response(success_result_output, res);
                return;
            }
            FAIL:
            {
                set_fail_response(fail_reason, res);
                return;
            }
            
        }
    );

    // IAM 등록된 회원에 대한 정보 조회
    APIsvr.Post(
        "/api/solution/iam/query/user",
        [&IneternalLogics](const httplib::Request& req, httplib::Response& res)
        {
            /*
                {
                    "userid" : "IDASdasd",
                }
            */
            json RequestBody;
            std::string fail_reason;
            try {
                RequestBody = json::parse(req.body);
                if (!RequestBody.contains("userid")) {
                    fail_reason = "Missing key: userid";
                    goto FAIL;
                }

                std::string userid = RequestBody["userid"].get<std::string>();
                if (!IneternalLogics.DatabaseManager.User_valid_check(userid)) {
                    fail_reason = "No such user";
                    goto FAIL;
                }

                json output = {
                    {"userid", userid},
                    {"valid", true}
                };
                set_success_response(output, res);
                return;
            }
            catch (...) {
                fail_reason = "Invalid JSON body";
            }

        FAIL:
        {
            set_fail_response(fail_reason, res);
        }
        }
    );

    // 로그인하여 "로그인한 Ticket을 전송"
    APIsvr.Post(
        "/api/solution/iam/ticket/login", // login하여 ticket을 클라이언트에게 전달(응답) 한다 .
        [&IneternalLogics](const httplib::Request& req, httplib::Response& res)
        {
            /*
                -In-
                {
                    "userid" : "IDASdasd",
                    "userpw" : "sha256_pw",
                }
            */
            json RequestBody;
            std::string fail_reason;
            try {
                RequestBody = json::parse(req.body);
                if (!RequestBody.contains("userid") || !RequestBody.contains("userpw")) {
                    fail_reason = "Missing key: userid";
                    goto FAIL;
                }

                std::string userid = RequestBody["userid"].get<std::string>();
                std::string userpw = RequestBody["userpw"].get<std::string>();

                IAM::Server::Database::Structs::TicketInfo output_ticket;
                if (!IneternalLogics.DatabaseManager.Generate_Ticket(userid, userpw, output_ticket)) {
                    fail_reason = "Can't Generate the Ticket";
                    goto FAIL;
                }

                json output = {
                    {"userid", userid},
                    {"ticket", output_ticket.Ticket},
                    {"start_timestamp_server", output_ticket.Start_Timestamp_Server},
                    {"timeout_timestamp_server", output_ticket.Timeout_Timestamp_Server}
                };
                set_success_response(output, res);
                return;
            }
            catch (...) {
                fail_reason = "Invalid JSON body";
            }

            /*
                -Out-
                {
                    "userid" : "IDASdasd",
                    "ticket" : "base64=",
                    "start_timestamp_server": 1234567,
                    "timeout_timestamp_server": 4325323
                }
            */
           FAIL:
            {
                set_fail_response(fail_reason, res);
            }
        }
    );
    // 직접적인 자신의 티겟의 타임아웃을 증가 (내부 epoch에 따라 결정)
    APIsvr.Post(
        "/api/solution/iam/ticket/update", // login하여 ticket을 클라이언트에게 전달(응답) 한다 .
        [&IneternalLogics](const httplib::Request& req, httplib::Response& res)
        {

        }
    );

    // IAM 등록된 회원에 대한 정보 조회를 "agent_id" 또는 "ipv4", "logon", ,,, 로부터 얻기
    APIsvr.Post(
        "/api/solution/iam/query/event/user/by_agent_id", // agent_id를 받아서 user정보 반환
        [&IneternalLogics](const httplib::Request& req, httplib::Response& res)
        {
            json RequestBody;
            std::string fail_reason;
            try {
                RequestBody = json::parse(req.body);
                if (!RequestBody.contains("agent_id")) {
                    fail_reason = "Missing key: agent_id";
                    goto FAIL;
                }

                IAM::Server::Database::Structs::UserInfo info;
                if (!IneternalLogics.DatabaseManager.Get_userinfo_BY_agent_id(
                        RequestBody["agent_id"].get<std::string>(), info))
                {
                    fail_reason = "Not found user by agent_id";
                    goto FAIL;
                }

                json output = {
                    {"userid", info.UserId},
                    {"username", info.UserName}
                };
                set_success_response(output, res);
                return;
            }
            catch (...) {
                fail_reason = "Invalid JSON body";
            }

        FAIL:
            set_fail_response(fail_reason, res);
        }
    );
    APIsvr.Post(
        "/api/solution/iam/query/event/user/by_ipv4", // agent_id를 받아서 user정보 반환
        [&IneternalLogics](const httplib::Request& req, httplib::Response& res)
        {
            json RequestBody;
            std::string fail_reason;
            try {
                RequestBody = json::parse(req.body);
                if (!RequestBody.contains("ipv4")) {
                    fail_reason = "Missing key: ipv4";
                    goto FAIL;
                }

                IAM::Server::Database::Structs::UserInfo info;
                if (!IneternalLogics.DatabaseManager.Get_userinfo_BY_ipv4(
                        RequestBody["ipv4"].get<std::string>(), info))
                {
                    fail_reason = "Not found user by ipv4";
                    goto FAIL;
                }

                json output = {
                    {"userid", info.UserId},
                    {"username", info.UserName}
                };
                set_success_response(output, res);
                return;
            }
            catch (...) {
                fail_reason = "Invalid JSON body";
            }

        FAIL:
            set_fail_response(fail_reason, res);
        
        }
    );
    APIsvr.Post(
        "/api/solution/iam/query/event/user/is_logon", // 현재 logon 중인가?
        [&IneternalLogics](const httplib::Request& req, httplib::Response& res)
        {
            json RequestBody;
            std::string fail_reason;
            try {
                RequestBody = json::parse(req.body);
                if (!RequestBody.contains("userid")) {
                    fail_reason = "Missing key: userid";
                    goto FAIL;
                }

                std::string userid = RequestBody["userid"].get<std::string>();
                bool is_logon = IneternalLogics.DatabaseManager.Is_Now_Login_User(userid);

                json output = { {"userid", userid}, {"is_logon", is_logon} };
                set_success_response(output, res);
                return;
            }
            catch (...) {
                fail_reason = "Invalid JSON body";
            }

        FAIL:
            set_fail_response(fail_reason, res);
        }
    );
    

    // IAM 등록된 회원에 대한 실시간 이벤트 정보 추가
    APIsvr.Post(
        "/api/solution/iam/add/event/user",
        [&IneternalLogics](const httplib::Request& req, httplib::Response& res)
        {
            /*
                {
                    "type" : "logon" or "logoff" or "ipv4" or "agentid" 중 하나
                    "data" : "해당 값"

                    // if type == logon 또는 logoff 일 때 "data" 값
                        => NULL 이거나 없거나 (무시함)
                            => type그 자체만으로 상태를 나타내므로
                    // if type == ipv4 일 때 "data" 값
                        => 해당 유저에 대한 ipv4를 등록할 때, (NDR이나 EDR에서 요청될 수 있다.)
                }
            */
           json RequestBody;
            std::string fail_reason;
            try {
                RequestBody = json::parse(req.body);
                if (!(RequestBody.contains("userid") && RequestBody.contains("type") && RequestBody.contains("requester"))) {
                    fail_reason = "Missing keys (userid, type, requester)";
                    goto FAIL;
                }

                std::string userid    = RequestBody["userid"].get<std::string>();
                std::string requester = RequestBody["requester"].get<std::string>();
                std::string type      = RequestBody["type"].get<std::string>();

                auto Now = IAM::Util::timestamp::GetNowTime();

                bool result = false;
                if (type == "logon")
                    result = IneternalLogics.DatabaseManager.Insert_User_Event_Logon(userid, requester, Now);
                else if (type == "logoff")
                    result = IneternalLogics.DatabaseManager.Insert_User_Event_Logoff(userid, requester, Now);
                else if (type == "agent_id" && RequestBody.contains("data"))
                    result = IneternalLogics.DatabaseManager.Insert_User_Event_AgentId(userid, requester, RequestBody["data"], Now);
                else if (type == "ipv4" && RequestBody.contains("data"))
                    result = IneternalLogics.DatabaseManager.Insert_User_Event_Ipv4(userid, requester, RequestBody["data"], Now);
                else {
                    fail_reason = "Invalid type or missing data";
                    goto FAIL;
                }

                if (!result) {
                    fail_reason = "DB insert failed";
                    goto FAIL;
                }

                set_success_response({}, res);
                return;
            }
            catch (...) {
                fail_reason = "Invalid JSON body";
            }

        FAIL:
            set_fail_response(fail_reason, res);
        }
    );


    std::cout << fmt::format("[IAM API SERVER] Listening on {}:{} ...", APIsvr_IP, APIsvr_PORT) << std::endl;
    APIsvr.listen(
        APIsvr_IP,
        APIsvr_PORT
    );

    return 0;
}