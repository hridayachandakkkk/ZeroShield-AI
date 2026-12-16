const jwt = require('jsonwebtoken');

function configureOwnerSocketRooms(io, secret) {
    io.use((socket, next) => {
        const token = socket.handshake.auth && socket.handshake.auth.token;
        if (!token) return next(new Error('Authentication is required for live updates.'));
        if (!secret) return next(new Error('Authentication is not configured on this server.'));
        try {
            const payload = jwt.verify(token, secret);
            if (!payload.id) return next(new Error('Invalid authentication token.'));
            socket.userId = String(payload.id);
            return next();
        } catch {
            return next(new Error('Invalid or expired authentication token.'));
        }
    });

    io.on('connection', (socket) => {
        if (socket.userId) socket.join(`user:${socket.userId}`);
    });
}

module.exports = { configureOwnerSocketRooms };
