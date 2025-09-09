const jwt = require("jsonwebtoken");

const checkAuth = (req, res, next) => {
    const getToken = req.session.token; 
    if (!getToken) {
        return res.status(401).json({ message: "Unauthorized" });
    } else {
        jwt.verify(getToken, process.env.JWT_SECRET, (err, decode) => {
            if (err) {
                return res.status(401).json({ message: "Unauthorized" });
            } else {
                req.user = decode;
                next();
            }
        });
        
    }
    // verify(getToken, process.env.JWT_SECRET);
}

const isAdmin = (req, res, next) => {
    if (!req.user) {
        return res.status(401).json({ message: "Unauthorized" });
    }
    if (req.user.role !== 'admin') {
        return res.status(403).json({ message: "Access denied: Admins only" });
    }
    next();
};

module.exports = { isAdmin, checkAuth };