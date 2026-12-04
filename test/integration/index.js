// Node 24's `node --test <dir>/` resolves the directory as a module (-> this index.js) instead of
// globbing it, so the package.json script "node --test --test-concurrency=1 test/integration/" lands here.
// Imports run the scenarios in order inside one process (sequential: they share the Docker host).
import './a-nodocker.test.js';
import './b-docker.test.js';
import './c-osmismatch.test.js';
import './d-upgrade.test.js';
import './e-upgrade-docker.test.js';
import './f-downgrade.test.js';
import './g-upgrade-mongo.test.js';
