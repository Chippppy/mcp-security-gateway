// Records when it starts and when the gateway closes its input.
const fs = require('fs');
const log = event => fs.appendFileSync(process.env.LIFECYCLE_LOG ?? process.argv[2], event + '\n');
log('start');
process.stdin.resume();
process.stdin.on('end', () => {
  log('end');
  process.exit(0);
});
