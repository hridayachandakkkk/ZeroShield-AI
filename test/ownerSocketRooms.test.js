const test = require('node:test');
const assert = require('node:assert/strict');
const jwt = require('jsonwebtoken');
const { configureOwnerSocketRooms } = require('../utils/ownerSocketRooms');

test('authenticated sockets join only the room matching the verified token owner', async () => {
    const secret = 'test-secret-that-is-not-used-outside-this-test';
    const ownerA = 'owner-a';
    const ownerB = 'owner-b';
    let authorize;
    let connected;
    const io = {
        use(handler) { authorize = handler; },
        on(event, handler) {
            if (event === 'connection') connected = handler;
        }
    };
    configureOwnerSocketRooms(io, secret);

    const rooms = [];
    const socket = {
        handshake: {
            auth: {
                token: jwt.sign({ id: ownerA }, secret),
                ownerId: ownerB
            }
        },
        join(room) { rooms.push(room); }
    };
    await new Promise((resolve, reject) => authorize(socket, (error) => error ? reject(error) : resolve()));
    connected(socket);
    assert.equal(socket.userId, ownerA);
    assert.deepEqual(rooms, [`user:${ownerA}`]);

    const expiredSocket = {
        handshake: { auth: { token: jwt.sign({ id: ownerB }, secret, { expiresIn: -1 }) } },
        join() { assert.fail('Invalid tokens must not join an owner room.'); }
    };
    await new Promise((resolve) => authorize(expiredSocket, (error) => {
        assert.match(error.message, /Invalid or expired/);
        resolve();
    }));
});
