const bcrypt = require("bcryptjs");
const pool = require("./db");

// Initialize users table if it doesn't exist
async function initializeAuth() {
    try {
        await pool.query(`
            CREATE TABLE IF NOT EXISTS users (
                id INT AUTO_INCREMENT PRIMARY KEY,
                username VARCHAR(50) UNIQUE NOT NULL,
                password_hash VARCHAR(255) NOT NULL,
                security_answer_hash VARCHAR(255) NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
            )
        `);

        // Add role column if it doesn't exist
        try {
            await pool.query("ALTER TABLE users ADD COLUMN role VARCHAR(20) DEFAULT 'viewer'");
        } catch (error) {
            // Column already exists, ignore error
        }

        // Check if admin user exists, if not create it
        const adminUsername = process.env.ADMIN_USERNAME || "admin";
        const [existingAdminUser] = await pool.query("SELECT id FROM users WHERE username = ?", [adminUsername]);

        if (existingAdminUser.length === 0) {
            const adminPassword = process.env.ADMIN_PASSWORD || "admin123";
            const securityAnswer = process.env.SECURITY_ANSWER || "krishna";
            const hashedPassword = await bcrypt.hash(adminPassword, 12);
            const hashedSecurityAnswer = await bcrypt.hash(securityAnswer, 12);

            await pool.query(
                "INSERT INTO users (username, password_hash, security_answer_hash, role) VALUES (?, ?, ?, ?)",
                [adminUsername, hashedPassword, hashedSecurityAnswer, "admin"]
            );
        } else {
            // Update existing admin user to have admin role
            await pool.query("UPDATE users SET role = 'admin' WHERE username = ?", [adminUsername]);
        }

        // Check if viewer user exists, if not create it
        const [existingViewerUser] = await pool.query("SELECT id FROM users WHERE username = ?", ["viewer"]);

        if (existingViewerUser.length === 0) {
            const viewerPassword = process.env.VIEWER_PASSWORD || "viewer123";
            const securityAnswer = process.env.SECURITY_ANSWER || "krishna";
            const hashedPassword = await bcrypt.hash(viewerPassword, 12);
            const hashedSecurityAnswer = await bcrypt.hash(securityAnswer, 12);

            await pool.query(
                "INSERT INTO users (username, password_hash, security_answer_hash, role) VALUES (?, ?, ?, ?)",
                ["viewer", hashedPassword, hashedSecurityAnswer, "viewer"]
            );
        }

        // Check if gaming user exists, if not create it
        const [existingGamingUser] = await pool.query("SELECT id FROM users WHERE username = ?", ["king"]);

        if (existingGamingUser.length === 0) {
            const gamingPassword = "queen";
            const securityAnswer = process.env.SECURITY_ANSWER || "krishna";
            const hashedPassword = await bcrypt.hash(gamingPassword, 12);
            const hashedSecurityAnswer = await bcrypt.hash(securityAnswer, 12);

            await pool.query(
                "INSERT INTO users (username, password_hash, security_answer_hash, role) VALUES (?, ?, ?, ?)",
                ["king", hashedPassword, hashedSecurityAnswer, "gamer"]
            );
        }

        // Check if permission user exists, if not create it
        const [existingPermissionUser] = await pool.query("SELECT id FROM users WHERE username = ?", ["permission"]);

        if (existingPermissionUser.length === 0) {
            const permissionPassword = "permission123";
            const securityAnswer = process.env.SECURITY_ANSWER || "krishna";
            const hashedPassword = await bcrypt.hash(permissionPassword, 12);
            const hashedSecurityAnswer = await bcrypt.hash(securityAnswer, 12);

            await pool.query(
                "INSERT INTO users (username, password_hash, security_answer_hash, role) VALUES (?, ?, ?, ?)",
                ["permission", hashedPassword, hashedSecurityAnswer, "super_admin"]
            );
        }

        // Create permissions table
        await pool.query(`
            CREATE TABLE IF NOT EXISTS permissions (
                id INT AUTO_INCREMENT PRIMARY KEY,
                role VARCHAR(20) NOT NULL,
                permission_name VARCHAR(100) NOT NULL,
                enabled BOOLEAN DEFAULT TRUE,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                UNIQUE KEY unique_role_permission (role, permission_name)
            )
        `);

        // Initialize default permissions
        await initializeDefaultPermissions();
    } catch (error) {
        console.error("Error initializing auth:", error);
    }
}

async function authenticateUser(username, password) {
    try {
        const [users] = await pool.query("SELECT * FROM users WHERE username = ?", [username]);

        if (users.length === 0) {
            return false;
        }

        const user = users[0];
        const isValidPassword = await bcrypt.compare(password, user.password_hash);

        return isValidPassword ? user : false;
    } catch (error) {
        console.error("Authentication error:", error);
        return false;
    }
}

async function verifySecurityAnswer(username, answer) {
    try {
        const [users] = await pool.query("SELECT security_answer_hash FROM users WHERE username = ?", [username]);

        if (users.length === 0) {
            return false;
        }

        const isValidAnswer = await bcrypt.compare(answer.toLowerCase().trim(), users[0].security_answer_hash);
        return isValidAnswer;
    } catch (error) {
        console.error("Security verification error:", error);
        return false;
    }
}

async function changePassword(username, newPassword) {
    try {
        if (!newPassword || newPassword.length < 6) {
            throw new Error("Password must be at least 6 characters long");
        }

        const hashedPassword = await bcrypt.hash(newPassword, 12);

        await pool.query(
            "UPDATE users SET password_hash = ?, updated_at = CURRENT_TIMESTAMP WHERE username = ?",
            [hashedPassword, username]
        );

        return true;
    } catch (error) {
        console.error("Password change error:", error);
        throw error;
    }
}

async function initializeDefaultPermissions() {
    const defaultPermissions = {
        viewer: [
            'view_supply_register',
            'view_demand_register', 
            'view_bill_register',
            'view_sanction_register',
            'view_dashboard',
            'search_records',
            'filter_records',
            'sort_records',
            'view_analytics',
            'view_homepage_analytics',
            'export_excel',
            'print_reports',
            'download_pdf',
            'generate_reports',
            'compare_years',
            'advanced_visualization',
            'change_financial_year',
            'view_backups',
            'dark_mode_toggle',
            'keyboard_shortcuts',
            'data_export_all'
        ],
        admin: [
            'view_supply_register',
            'view_demand_register',
            'view_bill_register', 
            'view_sanction_register',
            'view_dashboard',
            'search_records',
            'filter_records',
            'sort_records',
            'add_records',
            'edit_records',
            'delete_records',
            'import_excel',
            'export_excel',
            'view_backups',
            'move_records',
            'view_analytics',
            'view_homepage_analytics',
            'generate_reports',
            'print_reports',
            'download_pdf',
            'compare_years',
            'advanced_visualization',
            'change_financial_year',
            'session_management',
            'real_time_updates',
            'keyboard_shortcuts',
            'dark_mode_toggle',
            'data_export_all',
            'data_import_all',
            'api_access'
        ]
    };

    for (const [role, permissions] of Object.entries(defaultPermissions)) {
        for (const permission of permissions) {
            try {
                await pool.query(
                    "INSERT IGNORE INTO permissions (role, permission_name, enabled) VALUES (?, ?, ?)",
                    [role, permission, true]
                );
            } catch (error) {
                // Permission already exists, ignore
            }
        }
    }
}

async function getUserPermissions(role) {
    try {
        const [permissions] = await pool.query(
            "SELECT permission_name FROM permissions WHERE role = ? AND enabled = TRUE",
            [role]
        );
        return permissions.map(p => p.permission_name);
    } catch (error) {
        console.error("Error fetching user permissions:", error);
        return [];
    }
}

async function updatePermission(role, permissionName, enabled) {
    try {
        await pool.query(
            "UPDATE permissions SET enabled = ? WHERE role = ? AND permission_name = ?",
            [enabled, role, permissionName]
        );
        return true;
    } catch (error) {
        console.error("Error updating permission:", error);
        return false;
    }
}

async function getAllPermissions() {
    try {
        const [permissions] = await pool.query(
            "SELECT * FROM permissions ORDER BY role, permission_name"
        );
        return permissions;
    } catch (error) {
        console.error("Error fetching all permissions:", error);
        return [];
    }
}

module.exports = {
    initializeAuth,
    authenticateUser,
    verifySecurityAnswer,
    changePassword,
    getUserPermissions,
    updatePermission,
    getAllPermissions
};