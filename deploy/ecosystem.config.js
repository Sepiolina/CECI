// pm2 process file for CECI.
//   pm2 start deploy/ecosystem.config.js && pm2 save
// CECI is a native binary: interpreter "none", and a single instance
// (SQLite has one writer; do not use cluster mode).
module.exports = {
  apps: [
    {
      name: 'ceci',
      script: '/usr/local/bin/ceci',
      args: 'serve --config /etc/ceci/ceci.yaml',
      interpreter: 'none',
      exec_mode: 'fork',
      instances: 1,
      autorestart: true,
      max_restarts: 10,
      restart_delay: 2000,
      kill_timeout: 15000, // graceful shutdown: drain requests, flush audit samples, checkpoint WAL
      env: {
        // CECI_MASTER_KEY_FILE: '/etc/ceci/master.key',
        // CECI_LISTEN: '127.0.0.1:8080',
      },
    },
  ],
};
