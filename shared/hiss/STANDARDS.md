# Standards of Hiss, the rule language

Every new or changed rule is checked against this list before it is built. The
answer to a request says for each number that matters whether it fits, and when
it does not, names the form that would.

| # | Standard | It fits when | It does not |
|---|---|---|---|
| 1 | **One shape.** `TRIGGER -> ACTION(arguments)`; a site alone is short for `on connect(SITE)`. Commas join several triggers or several actions. | it is a new trigger, a new fact, a new action or a new argument | it needs a new sign, a new separator, or its own grammar |
| 2 | **One meaning.** A text can be read in one way only, in every place. | the same words mean the same in a policy and in the MITM tab | the reader has to know the place or the order to understand it |
| 3 | **One way to say it.** | nothing that exists can say it | it is a second spelling, unless the first is clearly longer for something used daily |
| 4 | **Reads as a sentence.** Facts are nouns, actions are verbs, triggers go behind `on`, whole words in small letters with `_`. | someone who never saw it can say what it does | abbreviations, `true` or a number without a name beside it |
| 5 | **Typed.** Every fact, argument, parameter and variable has one type. | the type is one of those there are, and a wrong value is refused at save | "a text that is read as something" |
| 6 | **Never guessed.** What is unclear is refused, with the text that would work. | the mistake can be told, with its place in the line | it is accepted and does something else, or nothing |
| 7 | **Checked before it is used.** Contradictions, rules that never count and names that lead to themselves are found at save. | the check can be written | it is only noticed while traffic runs |
| 8 | **Fails safe.** What is not known yet is neither yes nor no. | while a stricter rule could still fit, traffic waits or stops | traffic goes on as if the answer were no |
| 9 | **Always ends.** No loops, no recursion, a limit on size. | its cost can be told from its text | it can run for as long as someone's input decides |
| 10 | **Strength by action, not by line.** `!`, drop, redirect, route. | a new action has a place in that order | the meaning changes when lines are sorted or lists are joined |
| 11 | **A list of names is a list of rules.** One name on a line works. | a plain list from elsewhere still loads | names need something around them |
| 12 | **Same everywhere.** | it works on every platform, or is refused with the reason where it cannot | it is accepted and does nothing there |
| 13 | **Never changes under a saved rule.** | what is saved means the same after an update | it does not: then it goes in the next version of the language |
| 14 | **In the table.** Triggers, facts and actions are lines in `places.go`. | suggestions, colours, checks and documentation come from there | an app has its own list or its own parser |
| 15 | **Passive.** What a rule does is triggered by the person or their traffic. A function only works out an answer. | it acts when traffic matches; memory that starts so (`var`, `for: 10m`) fits too | it starts by itself, repeats, fetches or stores something: that is for an extension, which a rule can ask |

A request that breaks 2, 5, 6, 8, 9, 13 or 15 is not built in that form. For the
others the person can decide on an exception, which is written down here.

## Exceptions

None yet.

## Memory

All rules see the values of a `var` from before the match. What `set` changes
counts from the next trigger on, so the order of the lines does not matter.
