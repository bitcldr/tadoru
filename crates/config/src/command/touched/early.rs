//! What a route asks before it judges the proof of a person: whether the ledger has the answer already, and how
//! strong the proof has to be.
//!
//! A proof is used up before the command goes to the applier. So a repeat after a lost answer has none to
//! show, and a person learns too late that a recovery code is not enough. Both answers here save a proof and
//! open nothing: the applier asks the word of the command again under its lock.

use tadoru_core::rights::{Authority, Touched, Word};
use tadoru_core::{Again, UnixSeconds};

use super::super::applying::Purpose;
use super::super::handles::EarlyHandle;
use super::super::{Command, CommandError, refuse_no_revision};

/// `command` on the word `word` of the same account. The socket and the server have every word.
fn on_word(command: &Command, word: Word) -> Command {
    let mut command = command.clone();
    if let Authority::Account { word: own, .. } = &mut command.authority {
        *own = word;
    }
    command
}

impl EarlyHandle<'_> {
    /// The answer that a repeat of `command` gets, where the ledger holds it. `None` where the ledger holds no
    /// command of that id. The word of `command` is asked first.
    ///
    /// # Errors
    ///
    /// [`CommandError::NotAllowed`] where the caller lost the right, and the errors of a read of the ledger.
    pub fn repeat_of(self, command: &Command) -> Result<Option<CommandError>, CommandError> {
        self.manager.repeat_of(command)
    }

    /// [`EarlyHandle::repeat_of`] for a caller who shows no proof with a repeat: the caller is asked for all
    /// that the first try touched, but for the proof of the person. So a person who lost a right gets no answer
    /// of before. It applies nothing.
    ///
    /// One limit, which [`EarlyHandle::repeat_of`] has too: what the first try touched comes from the
    /// files of its revision. Where the server no longer keeps them, only the names of the files are asked. Then
    /// a person who lost the role of an administrator still gets the answer of an own change, which holds its
    /// revision and no value.
    ///
    /// Only for a command whose id holds the account, as the one of a request with a key does. The id of a
    /// request without a key names the change alone, so the answer there can be the one of another person.
    ///
    /// # Errors
    ///
    /// Those of [`EarlyHandle::repeat_of`].
    pub fn stored_for(self, command: &Command) -> Result<Option<CommandError>, CommandError> {
        self.repeat_of(&on_word(command, Word::ProofByPhone))
    }

    /// The word that the account of `command` needs for it, as the state is now. The word that `command` has
    /// says nothing here. `again` says what a refused try of the same id means, as for the save.
    ///
    /// A change that needs a stronger word when it gets its turn is refused then.
    ///
    /// # Errors
    ///
    /// [`CommandError::NotAllowed`] where no word is enough, because the account lacks a right, and the errors
    /// of a read of the state.
    pub fn word_for(
        self,
        command: &Command,
        again: Again,
        now: UnixSeconds,
    ) -> Result<Word, CommandError> {
        refuse_no_revision(&command.payload, &self.manager.roots)?;
        self.manager.in_turns(|guard, _| {
            let applying = self.manager.hold_by(guard, Purpose::Read)?;
            let mut word = Word::Role;
            // The names of the payload are asked before its files, so the second round can ask for more. The
            // word grows in each round, so this ends. A person who is no admin is refused with every word.
            loop {
                let asked = on_word(command, word);
                match applying.locked().ask_rights(&asked, again, now.value()) {
                    Err(CommandError::NotAllowed {
                        missing: Touched::AdminOnly { needs },
                    }) if needs > word => word = needs,
                    Err(error) => return Err(error),
                    Ok(_) => return Ok(word),
                }
            }
        })
    }
}
