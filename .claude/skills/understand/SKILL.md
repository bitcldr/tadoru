---
name: understand
description: Explain a concept, term, or piece of code briefly and plainly for learning, using a smaller and cheaper model. Use when the user says "help me to understand", "explain X to me", "what does X mean", "what is X", or "I don't understand X" - that is, when they want to learn something rather than change something.
---

# Understand

The user wants an explanation, not an edit. Route it to the `explainer` subagent, which
runs on a smaller model and answers briefly.

## Steps

1. **Work out what is being asked.** If the question refers back to the conversation
   ("what does that mean", "how does it relate"), resolve the reference yourself before
   dispatching - the subagent has no conversation history.

2. **Find the anchor, if there is one.** If the concept lives in this repository, locate
   the file and line so the explanation can point at real code. One `Grep` or `Glob` is
   usually enough. Do not read the file yourself; pass the pointer along.

3. **Dispatch.** Call the Agent tool with `subagent_type: "explainer"` and a prompt
   containing:
   - the exact question, with references resolved into plain terms
   - the file and line pointer, if found
   - one line of surrounding context if the question only makes sense with it

4. **Relay the answer verbatim.** Do not rewrite, expand, or re-explain it. Rewriting
   defeats the point: the whole reason for this skill is that the cheaper model produced
   the words. Add at most one sentence of your own, and only if the answer is factually
   wrong about this repository - in which case say so plainly and correct that specific
   point.

## Do not use this skill when

- The user is asking you to change, fix, or write code. Explanation that accompanies
  work you are doing anyway belongs in your normal answer.
- The question needs the full conversation to answer, such as "why did we decide that"
  or "what did Codex say". Answer those yourself; the subagent cannot see the history.
- The answer depends on a design decision in `docs/00-project/02-decisions.md` that only
  makes sense with the surrounding debate. Point at the ADR and explain it yourself.
