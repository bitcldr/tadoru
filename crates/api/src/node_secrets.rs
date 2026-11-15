//! The routes of the secrets of the node, `/api/node/secrets` (`11-console-parity/07-web-service.md`,
//! "The secrets of a node", ADR-343 points 6 to 9). [`body`] reads the body of a write. Tasks 8b
//! and 8c of the feature file add the channel to the secret task and the routes.

pub mod body;
