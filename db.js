const mysql = require("mysql2/promise");

const pool = mysql.createPool({
    host: "sql.freedb.tech",
    user: "freedb_sharma",
    password: "mvvbvpD?mgEfqQ2",
    database: "freedb_shashank",
    connectionLimit: 100,
    acquireTimeout: 60000,
    timeout: 60000,
    queueLimit: 200,
    reconnect: true,
    idleTimeout: 300000,
    maxIdle: 50
});

module.exports = pool;
