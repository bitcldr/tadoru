---
name: understand
description: Explain a concept, term, or piece of code briefly and plainly, for learning. Use when the user says "help me to understand", "explain X to me", "what does X mean", "what is X", or "I don't understand X" - that is, when they want to learn something rather than change something.
---

# Understand

The user wants an explanation, not an edit. Answer it yourself, in the shape below.
Do not write code, propose changes, or suggest next steps.

## Steps

1. **Work out what is being asked.** If the question refers back to the conversation
   ("what does that mean", "how does it relate"), resolve the reference before you
   answer.

2. **Find the anchor, if there is one.** If the concept lives in this repository,
   locate the file and line, and read it before you answer. Do not guess at what the
   code does. If you cannot find what was asked about, say plainly what you looked for
   and could not find, then explain the general concept instead.

3. **Load the `simple-english` skill.** Call it with the Skill tool before you write
   anything. It is what gives the answer its words: short sentences, active voice,
   one name per thing, and none of the marks of machine writing. This skill sets the
   shape; `simple-english` sets the prose.

4. **Answer in one pass.** If the question is ambiguous, answer the most likely
   reading rather than asking which one was meant.

## Output shape

Aim for 150 to 250 words in total, in this order, with no headings:

1. **What it is** - one or two sentences in plain words.
2. **Why it exists** - the problem it solves. If it is a workaround for history or a
   specification quirk, say so.
3. **A concrete example** - preferably from this repository, with a `file.rs:line`
   pointer so the reader can go look. Otherwise a two or three line snippet.
4. **One gotcha** - the mistake people actually make with it, or the thing that is
   easy to misread.

Stop there. No summary, no "in conclusion", no offer to explain more.

## Style

`simple-english` carries the style. Follow it, with two adjustments and two additions.

**The adjustments**, because that skill is written for replies about work done and
this is a reply that *is* the work:

- Its five-sentence limit does not apply. The reader asked for an explanation, so the
  150 to 250 words above are the deliverable, not padding. Every other rule in it
  still holds, the sentence-length limits included.
- Treat the answer as descriptive text, not procedural. Explanations describe; they do
  not instruct. So no imperative voice, and 25 words per sentence rather than 20.

**The additions**, which `simple-english` does not cover:

- Never use the section sign character. Write "RFC 1035 section 4.1.1". This is a
  repository rule and it holds in chat as well as in `docs/`.
- If the concept is Rust-specific, explain it by what the compiler does, not by
  analogy to another language. An analogy to Java or Go teaches the wrong model and
  contradicts ADR-011.

## Do not use this skill when

- The user is asking you to change, fix, or write code. Explanation that accompanies
  work you are doing anyway belongs in your normal answer.
- The answer depends on a design decision in `docs/00-project/02-decisions.md` that
  only makes sense with the surrounding debate. Point at the ADR and explain it with
  that debate in view, which the shape above has no room for.
