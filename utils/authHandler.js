let jwt = require('jsonwebtoken')
let userController = require("../controllers/users");
module.exports = {
    checkLogin: function (req, res, next) {
        try {
            let token;
            if (req.cookies.token) {
                token = req.cookies.token
            }
            else {
                let authorizationToken = req.headers.authorization;
                if (!authorizationToken.startsWith("Bearer")) {
                    res.status(403).send({
                        message: "ban chua dang nhap"
                    })
                    return;
                }
                token = authorizationToken.split(' ')[1];
            }
            let result = jwt.verify(token, 'HUTECH');
            if (result.exp > Date.now()) {
                req.userId = result.id;
                next();
            } else {
                res.status(403).send({
                    message: "ban chua dang nhap"
                })
            }
        } catch (error) {
            res.status(403).send({
                message: "ban chua dang nhap"
            })
            return;
        }
    },
    checkRole: function (...requiredRole) {
        return async function (req, res, next) {
            let userId = req.userId;
            let getUser = await userController.FindByID(userId);
            let roleName = getUser.role.name;
            if (requiredRole.includes(roleName)) {
                next()
            } else {
                res.status(403).send({
                    message: "ban khong co quyen"
                })
            }
        }
    },
    // Middleware kiểm tra quyền cho các hoạt động CRUD
    checkPermission: function(requiredPermission) {
        return async function (req, res, next) {
            try {
                // Nếu không cần đăng nhập, cho phép truy cập
                if (requiredPermission === 'public') {
                    return next();
                }

                // Kiểm tra đăng nhập
                let userId = req.userId;
                if (!userId) {
                    return res.status(403).send({
                        message: "ban chua dang nhap"
                    })
                }

                let getUser = await userController.FindByID(userId);
                let roleName = getUser.role.name;

                // Kiểm tra quyền theo action
                let hasPermission = false;

                switch(requiredPermission) {
                    case 'readAll':
                        // Tất cả user đã đăng nhập có quyền
                        hasPermission = true;
                        break;
                    case 'create':
                    case 'update':
                        // Mod và Admin có quyền
                        hasPermission = ['MODERATOR', 'ADMIN'].includes(roleName);
                        break;
                    case 'delete':
                        // Chỉ Admin có quyền
                        hasPermission = roleName === 'ADMIN';
                        break;
                    case 'admin':
                        // Chỉ Admin có quyền
                        hasPermission = roleName === 'ADMIN';
                        break;
                }

                if (hasPermission) {
                    next();
                } else {
                    res.status(403).send({
                        message: "ban khong co quyen"
                    })
                }
            } catch (error) {
                res.status(403).send({
                    message: "ban chua dang nhap"
                })
            }
        }
    }
}