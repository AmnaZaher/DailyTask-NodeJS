const { usersData } = require('../models/users');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');

const register = async (req, res) => {
    try {
        const { firstName, lastName, username, email, password, role } = req.body;

        if (!firstName || !lastName || !username || !email || !password) {
            return res.status(400).json({ message: "All inputs are required" });
        }

        const checkUser = await usersData.findOne({
            $or: [{ username }, { email }]
        });
        if (checkUser) {
            if (checkUser.username === username) {
                return res.status(400).json({ message: "Username already exists" });
            }
            if (checkUser.email === email) {
                return res.status(400).json({ message: "Email already exists" });
            }
        }

        if (password.length < 8) {
            return res.status(400).json({ message: "Password must be at least 8 characters" });
        }

        const hashPassword = await bcrypt.hash(password, 10);

        const addnewuser = new usersData({
            firstName,
            lastName,
            username,
            email,
            password: hashPassword,
            role: role || "user"  
        });

        await addnewuser.save();

        const token = jwt.sign(
            {
                id: addnewuser._id,
                firstName: addnewuser.firstName,
                lastName: addnewuser.lastName,
                email: addnewuser.email,
                role: addnewuser.role
            },
            process.env.JWT_SECRET,
            { expiresIn: "1m" }
        );

        req.session.token = token;

        return res.status(201).json({
            message: "User registered successfully",
            user: {
                id: addnewuser._id,
                firstName: addnewuser.firstName,
                lastName: addnewuser.lastName,
                username: addnewuser.username,
                email: addnewuser.email,
                role: addnewuser.role
            },
            token
        });

    } catch (err) {
        return res.status(500).json({ message: err.message });
    }
};

module.exports = { register };
