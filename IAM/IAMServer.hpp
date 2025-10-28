#ifndef IAM_SERVER_HPP
#define IAM_SERVER_HPP

#include "../Util/util.hpp"

#include "DatabaseManager/DatabaseManager.hpp"

namespace IAM
{
    namespace Server
    {
        class IAMServer
        {
            public:
                IAMServer(
                    std::string SqliteDbDir = "./IAM/DatabaseManager/DBs"
                ):DatabaseManager(SqliteDbDir)
                {}


                ~IAMServer() = default;
                
                IAM::Server::Database::IAMDatabase DatabaseManager;
        };
    }
}

#endif