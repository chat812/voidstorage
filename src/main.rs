mod db;

use db::Database;
use std::collections::HashMap;
use std::env;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use teloxide::prelude::*;
use teloxide::types::{
    ChatKind, MediaKind, MessageId, MessageKind, MessageOrigin, ParseMode,
};
use teloxide::utils::command::BotCommands;

const PAGE: i64 = 8;
const PIN_UNLOCK_SECONDS: u64 = 1800; // 30 minutes

#[derive(Clone)]
struct AppState {
    db: Arc<Database>,
    storage_chat_id: ChatId,
    /// user_id -> unlocked_until (unix timestamp)
    unlock_sessions: Arc<Mutex<HashMap<i64, u64>>>,
    /// user_id -> bundle_ids (None entry = not bundling)
    bundle_state: Arc<Mutex<HashMap<i64, Vec<i64>>>>,
}

impl AppState {
    fn is_unlocked(&self, user_id: i64) -> bool {
        if self.db.get_pin_hash(user_id).is_none() {
            return true;
        }
        let sessions = self.unlock_sessions.lock();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        sessions.get(&user_id).map_or(false, |&until| now < until)
    }

    fn unlock(&self, user_id: i64) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        self.unlock_sessions
            .lock()
            .insert(user_id, now + PIN_UNLOCK_SECONDS);
    }
}

#[derive(BotCommands, Clone)]
#[command(rename_rule = "lowercase")]
enum Command {
    Start,
    Help,
    #[command(parse_with = "split")]
    Setpin(String),
    #[command(parse_with = "split")]
    Changepin(String),
    Removepin,
    #[command(parse_with = "split")]
    Unlock(String),
    #[command(description = "list secrets")]
    List(String),
    #[command(parse_with = "split")]
    Get(String),
    Getall,
    #[command(description = "tag a secret")]
    Tag(String),
    Bundle,
    #[command(description = "search secrets")]
    Search(String),
    #[command(parse_with = "split")]
    Delete(String),
    Clear,
}

fn escape_md(s: &str) -> String {
    s.replace('_', "\\_")
        .replace('*', "\\*")
        .replace('[', "\\[")
        .replace('`', "\\`")
}

fn fmt_tags(tags: &Option<String>) -> String {
    match tags {
        Some(t) if !t.is_empty() => {
            let parts: Vec<&str> = t.split(',').collect();
            format!(" [{}]", parts.join(", "))
        }
        _ => String::new(),
    }
}

fn fmt_list_row(r: &db::ListRow) -> String {
    let label = escape_md(r.label.as_deref().unwrap_or("—"));
    let tags = fmt_tags(&r.tags);
    let fwd = r
        .fwd_from
        .as_ref()
        .map(|f| format!(" <- {}", escape_md(f)))
        .unwrap_or_default();
    let bundle = if r.item_count > 1 {
        format!("({} items) ", r.item_count)
    } else {
        String::new()
    };
    format!(
        "`#{}` {}{}{}{} _{}_",
        r.entry_id, bundle, label, tags, fwd, r.stored_ts
    )
}

fn short_label(msg: &Message) -> String {
    if let Some(text) = msg.text() {
        return text.chars().take(80).collect();
    }
    if let Some(cap) = msg.caption() {
        return cap.chars().take(80).collect();
    }
    if let MessageKind::Common(common) = &msg.kind {
        match &common.media_kind {
            MediaKind::Document(d) => {
                return d
                    .document
                    .file_name
                    .clone()
                    .unwrap_or_else(|| "document".into());
            }
            MediaKind::Photo(_) => return "photo".into(),
            MediaKind::Video(_) => return "video".into(),
            MediaKind::Audio(a) => {
                let name = a
                    .audio
                    .title
                    .as_deref()
                    .or(a.audio.file_name.as_deref())
                    .unwrap_or("");
                return format!("audio: {name}");
            }
            MediaKind::Voice(_) => return "voice message".into(),
            MediaKind::VideoNote(_) => return "video note".into(),
            MediaKind::Sticker(s) => {
                let emoji = s.sticker.emoji.as_deref().unwrap_or("");
                return format!("sticker {emoji}");
            }
            MediaKind::Contact(c) => {
                return format!("contact: {}", c.contact.first_name);
            }
            MediaKind::Location(l) => {
                return format!(
                    "location ({}, {})",
                    l.location.latitude, l.location.longitude
                );
            }
            _ => {}
        }
    }
    "message".into()
}

fn fwd_origin_label(msg: &Message) -> Option<String> {
    let fwd = msg.forward_origin()?;
    match fwd {
        MessageOrigin::User { sender_user, .. } => {
            let name = sender_user.full_name();
            Some(
                sender_user
                    .username
                    .as_ref()
                    .map(|un| format!("{name} (@{un})"))
                    .unwrap_or(name),
            )
        }
        MessageOrigin::Chat { sender_chat, .. } => {
            Some(sender_chat.title().unwrap_or("chat").to_string())
        }
        MessageOrigin::Channel { chat, .. } => {
            Some(chat.title().unwrap_or("channel").to_string())
        }
        MessageOrigin::HiddenUser {
            sender_user_name, ..
        } => Some(sender_user_name.clone()),
    }
}

fn is_private(msg: &Message) -> bool {
    matches!(msg.chat.kind, ChatKind::Private(_))
}

async fn handle_command(
    bot: Bot,
    msg: Message,
    cmd: Command,
    state: AppState,
) -> ResponseResult<()> {
    let user_id = msg.from.as_ref().map(|u| u.id.0 as i64).unwrap_or(0);

    match cmd {
        Command::Start | Command::Help => {
            let text = "*Secret Store Bot*\n\n\
                Forward or send me anything — text, photos, files, voice notes — and I'll keep it safe.\n\n\
                *Retrieval*\n\
                /list — browse your stored secrets\n\
                /getall — retrieve every secret at once\n\
                /get <id> — retrieve a secret (or whole bundle)\n\
                /search <words> — search by label\n\
                /search #tag — search by tag\n\n\
                *Organisation*\n\
                /tag <id> <tag1> ... — add tags to a secret\n\
                /bundle — start or finish a multi-message bundle\n\n\
                *PIN lock*\n\
                /setpin <pin> — lock your secrets with a PIN\n\
                /unlock <pin> — unlock for 30 minutes\n\
                /changepin <pin> — change your PIN\n\
                /removepin — remove PIN lock\n\n\
                *Management*\n\
                /delete <id> — remove a secret\n\
                /clear — delete all secrets\n\
                /help — show this message";
            bot.send_message(msg.chat.id, text)
                .parse_mode(ParseMode::Markdown)
                .await?;
        }

        Command::Setpin(pin) => {
            if !is_private(&msg) {
                bot.send_message(msg.chat.id, "This command only works in our private chat.")
                    .await?;
                return Ok(());
            }
            if pin.is_empty() || pin.len() < 4 {
                bot.send_message(msg.chat.id, "Usage: /setpin <pin> (min 4 characters)")
                    .await?;
                return Ok(());
            }
            state.db.set_pin(user_id, &pin);
            let _ = bot.delete_message(msg.chat.id, msg.id).await;
            bot.send_message(
                msg.chat.id,
                "PIN set. Your secrets are now locked.\nUse /unlock <pin> to access them (session lasts 30 min).",
            )
            .await?;
        }

        Command::Changepin(pin) => {
            if !is_private(&msg) {
                bot.send_message(msg.chat.id, "This command only works in our private chat.")
                    .await?;
                return Ok(());
            }
            if !state.is_unlocked(user_id) {
                bot.send_message(msg.chat.id, "Locked. Use /unlock <pin> to access your secrets.")
                    .await?;
                return Ok(());
            }
            if pin.is_empty() || pin.len() < 4 {
                bot.send_message(msg.chat.id, "Usage: /changepin <newpin> (min 4 characters)")
                    .await?;
                return Ok(());
            }
            state.db.set_pin(user_id, &pin);
            state.unlock(user_id);
            let _ = bot.delete_message(msg.chat.id, msg.id).await;
            bot.send_message(msg.chat.id, "PIN changed.").await?;
        }

        Command::Removepin => {
            if !is_private(&msg) {
                bot.send_message(msg.chat.id, "This command only works in our private chat.")
                    .await?;
                return Ok(());
            }
            if !state.is_unlocked(user_id) {
                bot.send_message(msg.chat.id, "Locked. Use /unlock <pin> to access your secrets.")
                    .await?;
                return Ok(());
            }
            state.db.remove_pin(user_id);
            state.unlock_sessions.lock().remove(&user_id);
            bot.send_message(msg.chat.id, "PIN removed. Secrets are no longer locked.")
                .await?;
        }

        Command::Unlock(pin) => {
            if !is_private(&msg) {
                bot.send_message(msg.chat.id, "This command only works in our private chat.")
                    .await?;
                return Ok(());
            }
            if pin.is_empty() {
                bot.send_message(msg.chat.id, "Usage: /unlock <pin>")
                    .await?;
                return Ok(());
            }
            let _ = bot.delete_message(msg.chat.id, msg.id).await;
            if state.db.verify_pin(user_id, &pin) {
                state.unlock(user_id);
                bot.send_message(
                    msg.chat.id,
                    format!("Unlocked for {} minutes.", PIN_UNLOCK_SECONDS / 60),
                )
                .await?;
            } else {
                bot.send_message(msg.chat.id, "Wrong PIN.").await?;
            }
        }

        Command::List(arg) => {
            if !is_private(&msg) {
                bot.send_message(msg.chat.id, "Retrieval commands only work in our private chat.")
                    .await?;
                return Ok(());
            }
            if !state.is_unlocked(user_id) {
                bot.send_message(msg.chat.id, "Locked. Use /unlock <pin> to access your secrets.")
                    .await?;
                return Ok(());
            }
            let page: i64 = arg.trim().parse::<i64>().unwrap_or(1).max(1) - 1;
            let total = state.db.count_secrets(user_id);
            if total == 0 {
                bot.send_message(msg.chat.id, "You have no stored secrets yet.")
                    .await?;
                return Ok(());
            }
            let rows = state.db.list_secrets(user_id, page * PAGE, PAGE);
            let mut lines = vec![format!("*Your secrets* — {} total (page {})\n", total, page + 1)];
            for r in &rows {
                lines.push(fmt_list_row(r));
            }
            if (page + 1) * PAGE < total {
                lines.push(format!("\n/list {} for next page", page + 2));
            }
            bot.send_message(msg.chat.id, lines.join("\n"))
                .parse_mode(ParseMode::Markdown)
                .await?;
        }

        Command::Get(arg) => {
            if !is_private(&msg) {
                bot.send_message(msg.chat.id, "Retrieval commands only work in our private chat.")
                    .await?;
                return Ok(());
            }
            if !state.is_unlocked(user_id) {
                bot.send_message(msg.chat.id, "Locked. Use /unlock <pin> to access your secrets.")
                    .await?;
                return Ok(());
            }
            let Ok(entry_id) = arg.trim().parse::<i64>() else {
                bot.send_message(msg.chat.id, "Usage: /get <id>").await?;
                return Ok(());
            };
            let rows = state.db.get_bundle_secrets(user_id, entry_id);
            if rows.is_empty() {
                bot.send_message(msg.chat.id, format!("No secret #{entry_id} found."))
                    .await?;
                return Ok(());
            }
            for row in &rows {
                bot.copy_message(
                    msg.chat.id,
                    state.storage_chat_id,
                    MessageId(row.store_msg_id as i32),
                )
                .await?;
            }
        }

        Command::Getall => {
            if !is_private(&msg) {
                bot.send_message(msg.chat.id, "Retrieval commands only work in our private chat.")
                    .await?;
                return Ok(());
            }
            if !state.is_unlocked(user_id) {
                bot.send_message(msg.chat.id, "Locked. Use /unlock <pin> to access your secrets.")
                    .await?;
                return Ok(());
            }
            let rows = state.db.get_all_secrets(user_id);
            if rows.is_empty() {
                bot.send_message(msg.chat.id, "You have no stored secrets yet.")
                    .await?;
                return Ok(());
            }
            bot.send_message(msg.chat.id, format!("Sending all {} secrets...", rows.len()))
                .await?;
            for row in &rows {
                if let Err(e) = bot
                    .copy_message(
                        msg.chat.id,
                        state.storage_chat_id,
                        MessageId(row.store_msg_id as i32),
                    )
                    .await
                {
                    log::error!("Failed to copy secret #{}: {}", row.id, e);
                    bot.send_message(
                        msg.chat.id,
                        format!(
                            "Could not retrieve secret `#{}` — may have been deleted from storage.",
                            row.id
                        ),
                    )
                    .parse_mode(ParseMode::Markdown)
                    .await?;
                }
            }
        }

        Command::Tag(arg) => {
            if !is_private(&msg) {
                bot.send_message(msg.chat.id, "This command only works in our private chat.")
                    .await?;
                return Ok(());
            }
            if !state.is_unlocked(user_id) {
                bot.send_message(msg.chat.id, "Locked. Use /unlock <pin> to access your secrets.")
                    .await?;
                return Ok(());
            }
            let parts: Vec<&str> = arg.split_whitespace().collect();
            if parts.len() < 2 {
                bot.send_message(msg.chat.id, "Usage: /tag <id> <tag1> [tag2 ...]")
                    .await?;
                return Ok(());
            }
            let Ok(secret_id) = parts[0].parse::<i64>() else {
                bot.send_message(msg.chat.id, "Usage: /tag <id> <tag1> [tag2 ...]")
                    .await?;
                return Ok(());
            };
            let tags: Vec<String> = parts[1..]
                .iter()
                .map(|t| t.trim_start_matches('#').to_lowercase())
                .collect();
            if state.db.set_tags(user_id, secret_id, &tags) {
                bot.send_message(
                    msg.chat.id,
                    format!("Tagged `#{}` with: {}", secret_id, tags.join(", ")),
                )
                .parse_mode(ParseMode::Markdown)
                .await?;
            } else {
                bot.send_message(msg.chat.id, format!("No secret #{secret_id} found."))
                    .await?;
            }
        }

        Command::Bundle => {
            if !is_private(&msg) {
                bot.send_message(msg.chat.id, "This command only works in our private chat.")
                    .await?;
                return Ok(());
            }
            enum BundleAction {
                TooFew,
                Finish { bundle_id: i64, ids: Vec<i64> },
                Start,
            }
            let action = {
                let mut bundles = state.bundle_state.lock();
                if let Some(ids) = bundles.remove(&user_id) {
                    if ids.len() < 2 {
                        BundleAction::TooFew
                    } else {
                        BundleAction::Finish {
                            bundle_id: ids[0],
                            ids,
                        }
                    }
                } else {
                    bundles.insert(user_id, Vec::new());
                    BundleAction::Start
                }
            };
            match action {
                BundleAction::TooFew => {
                    bot.send_message(msg.chat.id, "Bundle needs at least 2 items. Cancelled.")
                        .await?;
                }
                BundleAction::Finish { bundle_id, ids } => {
                    state.db.set_bundle(&ids, bundle_id);
                    bot.send_message(
                        msg.chat.id,
                        format!(
                            "Bundle `#{}` saved with {} items. Retrieve with `/get {}`",
                            bundle_id,
                            ids.len(),
                            bundle_id
                        ),
                    )
                    .parse_mode(ParseMode::Markdown)
                    .await?;
                }
                BundleAction::Start => {
                    bot.send_message(
                        msg.chat.id,
                        "Bundle mode ON — forward messages now, then send /bundle again to finish.",
                    )
                    .await?;
                }
            }
        }

        Command::Search(query) => {
            if !is_private(&msg) {
                bot.send_message(msg.chat.id, "Retrieval commands only work in our private chat.")
                    .await?;
                return Ok(());
            }
            if !state.is_unlocked(user_id) {
                bot.send_message(msg.chat.id, "Locked. Use /unlock <pin> to access your secrets.")
                    .await?;
                return Ok(());
            }
            let query = query.trim().to_string();
            if query.is_empty() {
                bot.send_message(msg.chat.id, "Usage: /search <words> or /search #tag")
                    .await?;
                return Ok(());
            }
            let rows = state.db.search_secrets(user_id, &query, 10);
            if rows.is_empty() {
                bot.send_message(msg.chat.id, "No matches found.").await?;
                return Ok(());
            }
            let mut lines = vec![format!("*Search: {}*\n", escape_md(&query))];
            for r in &rows {
                let label = escape_md(r.label.as_deref().unwrap_or("—"));
                let tags = fmt_tags(&r.tags);
                let fwd = r
                    .fwd_from
                    .as_ref()
                    .map(|f| format!(" <- {}", escape_md(f)))
                    .unwrap_or_default();
                let bundle = if r.bundle_id.is_some() { "bundle " } else { "" };
                lines.push(format!(
                    "`#{}` {}{}{}{} _{}_",
                    r.id, bundle, label, tags, fwd, r.stored_ts
                ));
            }
            bot.send_message(msg.chat.id, lines.join("\n"))
                .parse_mode(ParseMode::Markdown)
                .await?;
        }

        Command::Delete(arg) => {
            if !is_private(&msg) {
                bot.send_message(msg.chat.id, "This command only works in our private chat.")
                    .await?;
                return Ok(());
            }
            if !state.is_unlocked(user_id) {
                bot.send_message(msg.chat.id, "Locked. Use /unlock <pin> to access your secrets.")
                    .await?;
                return Ok(());
            }
            let Ok(secret_id) = arg.trim().parse::<i64>() else {
                bot.send_message(msg.chat.id, "Usage: /delete <id>").await?;
                return Ok(());
            };
            if state.db.delete_secret(user_id, secret_id) {
                bot.send_message(msg.chat.id, format!("Secret #{secret_id} deleted."))
                    .await?;
            } else {
                bot.send_message(msg.chat.id, format!("No secret #{secret_id} found."))
                    .await?;
            }
        }

        Command::Clear => {
            if !is_private(&msg) {
                bot.send_message(msg.chat.id, "This command only works in our private chat.")
                    .await?;
                return Ok(());
            }
            if !state.is_unlocked(user_id) {
                bot.send_message(msg.chat.id, "Locked. Use /unlock <pin> to access your secrets.")
                    .await?;
                return Ok(());
            }
            let count = state.db.count_secrets(user_id);
            if count == 0 {
                bot.send_message(msg.chat.id, "Nothing to clear.").await?;
                return Ok(());
            }
            state.db.clear_secrets(user_id);
            bot.send_message(msg.chat.id, format!("Cleared {count} secret(s)."))
                .await?;
        }
    }

    Ok(())
}

async fn handle_message(bot: Bot, msg: Message, state: AppState) -> ResponseResult<()> {
    let user_id = msg.from.as_ref().map(|u| u.id.0 as i64).unwrap_or(0);
    if user_id == 0 {
        return Ok(());
    }

    // in groups only store forwarded messages
    if !is_private(&msg) && msg.forward_origin().is_none() {
        return Ok(());
    }

    let stored = bot
        .forward_message(state.storage_chat_id, msg.chat.id, msg.id)
        .await;

    let stored = match stored {
        Ok(s) => s,
        Err(e) => {
            log::error!("Failed to forward to storage: {}", e);
            bot.send_message(
                msg.chat.id,
                "Could not store that message. Make sure I'm an admin in the storage group.",
            )
            .await?;
            return Ok(());
        }
    };

    let label = short_label(&msg);
    let fwd = fwd_origin_label(&msg);
    let secret_id = state.db.insert_secret(
        user_id,
        stored.id.0 as i64,
        Some(&label),
        fwd.as_deref(),
    );

    // check if bundling
    let is_bundling = {
        let mut bundles = state.bundle_state.lock();
        if let Some(ids) = bundles.get_mut(&user_id) {
            ids.push(secret_id);
            let count = ids.len();
            Some(count)
        } else {
            None
        }
    };

    if let Some(count) = is_bundling {
        let plural = if count > 1 { "s" } else { "" };
        bot.send_message(
            msg.chat.id,
            format!("Added to bundle ({count} item{plural} so far). Send /bundle to finish."),
        )
        .await?;
    } else {
        bot.send_message(
            msg.chat.id,
            format!("Stored as `#{secret_id}` — retrieve with `/get {secret_id}`"),
        )
        .parse_mode(ParseMode::Markdown)
        .await?;
    }

    Ok(())
}

#[tokio::main]
async fn main() {
    dotenv::dotenv().ok();
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
        .format_timestamp_secs()
        .init();

    let bot_token = env::var("BOT_TOKEN").expect("BOT_TOKEN not set");
    let storage_chat_id: i64 = env::var("STORAGE_CHAT_ID")
        .expect("STORAGE_CHAT_ID not set")
        .parse()
        .expect("STORAGE_CHAT_ID must be an integer");

    let db_path: PathBuf = env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .join("secrets.db");
    // If COPYCAT_DB_PATH is set, use that instead
    let db_path = env::var("COPYCAT_DB_PATH")
        .map(PathBuf::from)
        .unwrap_or(db_path);

    log::info!("Database: {}", db_path.display());

    let state = AppState {
        db: Arc::new(Database::open(&db_path)),
        storage_chat_id: ChatId(storage_chat_id),
        unlock_sessions: Arc::new(Mutex::new(HashMap::new())),
        bundle_state: Arc::new(Mutex::new(HashMap::new())),
    };

    let bot = if let Ok(api) = env::var("TELEGRAM_API_URL") {
        let api_url = url::Url::parse(&api).expect("invalid TELEGRAM_API_URL");
        Bot::new(bot_token).set_api_url(api_url)
    } else {
        Bot::new(bot_token)
    };

    let handler = dptree::entry()
        .branch(
            Update::filter_message()
                .filter_command::<Command>()
                .endpoint(handle_command),
        )
        .branch(Update::filter_message().endpoint(handle_message));

    log::info!("Bot starting...");
    Dispatcher::builder(bot, handler)
        .dependencies(dptree::deps![state])
        .default_handler(|_| async {})
        .error_handler(LoggingErrorHandler::with_custom_text("Unhandled error"))
        .enable_ctrlc_handler()
        .build()
        .dispatch()
        .await;
}
