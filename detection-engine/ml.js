const { spawn } = require('child_process');
const path = require('path');

function runPython(action, events, options = {}) {
    const python = process.env.PYTHON_EXECUTABLE || 'python';
    const script = path.resolve(__dirname, '..', 'ml-engine', 'anomaly_detector.py');
    const args = [script, action];
    if (options.model) args.push('--model', options.model);
    if (options.modelDir) args.push('--model-dir', options.modelDir);

    return new Promise((resolve, reject) => {
        const child = spawn(python, args, { stdio: ['pipe', 'pipe', 'pipe'] });
        let stdout = '';
        let stderr = '';
        child.stdout.on('data', (chunk) => { stdout += chunk.toString(); });
        child.stderr.on('data', (chunk) => { stderr += chunk.toString(); });
        child.on('error', reject);
        child.on('close', (code) => {
            if (code !== 0) return reject(new Error(stderr.trim() || `ML process exited with code ${code}`));
            try {
                resolve(JSON.parse(stdout));
            } catch (error) {
                reject(new Error('ML engine returned invalid JSON.'));
            }
        });
        child.stdin.end(JSON.stringify({ events }));
    });
}

module.exports = { runPython };
