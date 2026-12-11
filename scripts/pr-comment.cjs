// Publica (ou atualiza) o comentário do npm-guard no PR. Chamado pelo action.yml via actions/github-script;
// fica num arquivo à parte para ser testado (test/pr-comment.test.mjs) com um `github` falso.
"use strict";
const fs = require("fs");

const MARKER = "<!-- npm-guard -->";

/** @returns {"skipped" | "updated" | "created"} */
async function postComment({ github, context, file }) {
  if (!file || !fs.existsSync(file) || fs.statSync(file).size === 0) return "skipped";
  const body = fs.readFileSync(file, "utf8");
  const { owner, repo } = context.repo;
  const issue_number = context.payload.pull_request.number;
  const comments = await github.paginate(github.rest.issues.listComments, { owner, repo, issue_number, per_page: 100 });
  // Só o comentário do próprio bot: um humano que cite o marcador não tem o comentário sobrescrito.
  const mine = comments.find((c) => c.user?.type === "Bot" && typeof c.body === "string" && c.body.includes(MARKER));
  if (mine) {
    await github.rest.issues.updateComment({ owner, repo, comment_id: mine.id, body });
    return "updated";
  }
  await github.rest.issues.createComment({ owner, repo, issue_number, body });
  return "created";
}

module.exports = { postComment, MARKER };
