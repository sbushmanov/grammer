// Telegram Message Archiving Application
// This application connects to Telegram using the Grammers client library and archives
// messages from a specific channel to local JSON files for persistence and analysis.

use chrono::{DateTime, Utc}; // For handling timestamps in UTC timezone
use grammers_client::{Client, Config, SignInError, types::Chat}; // Telegram MTProto client
use grammers_session::Session; // Session management for maintaining authentication state
use serde::{Deserialize, Serialize}; // JSON serialization/deserialization
use std::{env, fs, path::Path}; // Environment variables, file system operations, path handling

// Checkpoint structure to track the last processed message and avoid duplicates
// This is persisted to disk as JSON to maintain state between application runs
#[derive(Serialize, Deserialize, Debug)]
struct Checkpoint {
    channel_username: String,       // The target channel we're monitoring
    last_message_id: i32,           // ID of the last message we processed
    last_check_date: DateTime<Utc>, // When we last checked for new messages
}

// Structure representing a saved message from Telegram
// We only store the essential information needed for archival purposes
#[derive(Serialize, Deserialize, Debug)]
struct SavedMessage {
    id: i32,             // Telegram's unique message ID
    date: DateTime<Utc>, // When the message was sent
    text: String,        // The message content/text
}

impl Checkpoint {
    // Load existing checkpoint from file, or create a new one if file doesn't exist
    // This ensures we can resume from where we left off without reprocessing old messages
    fn load_or_create(channel: &str, file_path: &str) -> Result<Self, Box<dyn std::error::Error>> {
        if Path::new(file_path).exists() {
            // Load existing checkpoint from JSON file
            let data = fs::read_to_string(file_path)?;
            Ok(serde_json::from_str(&data)?)
        } else {
            // Create new checkpoint starting from message ID 0 (will process all messages)
            let checkpoint = Self {
                channel_username: channel.into(),
                last_message_id: 0, // Start from the beginning
                last_check_date: Utc::now(),
            };
            // Save the new checkpoint immediately to establish the file
            checkpoint.save(file_path)?;
            Ok(checkpoint)
        }
    }

    // Persist the current checkpoint state to disk as pretty-formatted JSON
    // This is called after processing new messages to update our progress
    fn save(&self, file_path: &str) -> Result<(), Box<dyn std::error::Error>> {
        fs::write(file_path, serde_json::to_string_pretty(self)?)?;
        Ok(())
    }
}

// Load previously saved messages from the JSON archive file
// Returns an empty vector if the file doesn't exist (first run)
fn load_existing_messages(
    file_path: &str,
) -> Result<Vec<SavedMessage>, Box<dyn std::error::Error>> {
    if Path::new(file_path).exists() {
        let data = fs::read_to_string(file_path)?;
        Ok(serde_json::from_str(&data)?)
    } else {
        // Return empty vector for first run when no archive exists yet
        Ok(Vec::new())
    }
}

// Save all messages (existing + new) to the JSON archive file
// The entire message collection is saved each time to maintain data integrity
fn save_messages(
    messages: &[SavedMessage],
    file_path: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    // Use pretty formatting for better human readability of the JSON file
    fs::write(file_path, serde_json::to_string_pretty(messages)?)?;
    Ok(())
}

// Load Telegram session from file to avoid re-authentication
// Session files contain encrypted authentication tokens that persist between runs
fn load_session(session_file: &str) -> Result<Session, Box<dyn std::error::Error>> {
    if Path::new(session_file).exists() {
        match Session::load_file(session_file) {
            Ok(session) => {
                println!("Loaded existing session file");
                Ok(session)
            }
            Err(e) => {
                // If session file is corrupted, create a new one (user will need to re-authenticate)
                println!("Error loading session file: {}. Creating new session.", e);
                Ok(Session::new())
            }
        }
    } else {
        // First run - no session file exists yet
        println!("No session file found. Creating new session.");
        Ok(Session::new())
    }
}

// Handle Telegram authentication process including 2FA support
// This function guides the user through phone number verification and optional password entry
async fn authenticate_client(
    client: &mut Client,
    session_file: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    if !client.is_authorized().await? {
        println!("Not authenticated. Starting login process...");

        // Step 1: Get phone number from user
        println!("Enter your phone number (international format, e.g., +1234567890):");
        let mut phone = String::new();
        std::io::stdin().read_line(&mut phone)?;
        let phone = phone.trim();

        // Step 2: Request login code from Telegram servers
        let token = client.request_login_code(&phone).await?;
        println!("Login code sent to your Telegram account. Enter the code:");

        // Step 3: Get verification code from user
        let mut code = String::new();
        std::io::stdin().read_line(&mut code)?;
        let code = code.trim();

        // Step 4: Attempt to sign in with the verification code
        match client.sign_in(&token, &code).await {
            Ok(_) => {
                // Simple login successful - save session for future use
                println!("Successfully logged in!");
                client.session().save_to_file(session_file)?;
                println!("Session saved to: {}", session_file);
            }
            Err(SignInError::PasswordRequired(password_token)) => {
                // 2FA (Two-Factor Authentication) is enabled - need password
                println!("2FA enabled. Enter your password:");
                let mut password = String::new();
                std::io::stdin().read_line(&mut password)?;
                client
                    .check_password(password_token, password.trim())
                    .await?;
                println!("2FA authentication successful!");
                // Save session after successful 2FA
                client.session().save_to_file(session_file)?;
                println!("Session saved to: {}", session_file);
            }
            Err(e) => {
                // Any other authentication error - propagate it up
                return Err(e.into());
            }
        }
    } else {
        // Client is already authenticated from the loaded session
        println!("Already authenticated via session file.");
    }
    Ok(())
}

// Main application entry point
// Uses tokio async runtime for handling Telegram API calls
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Load Telegram API credentials from environment variables
    // These must be obtained from https://my.telegram.org/auth
    let api_id: i32 = env::var("TELEGRAM_API_ID")?
        .parse()
        .expect("TELEGRAM_API_ID must be an integer");
    let api_hash = env::var("TELEGRAM_API_HASH")?;

    // Initialize session and client connection
    let session_file = "session.session";
    let session = load_session(session_file)?;

    // Create and connect the Telegram client with our credentials
    let mut client = Client::connect(Config {
        session,
        api_id,
        api_hash: api_hash.clone().into(),
        params: Default::default(), // Use default connection parameters
    })
    .await?;

    // Ensure we're authenticated before proceeding with message retrieval
    println!("Checking authorization status...");
    if !client.is_authorized().await? {
        println!("Client not authorized. Starting authentication...");
        authenticate_client(&mut client, session_file).await?;
    } else {
        println!("Client already authorized via session.");
    }

    println!("Client connected successfully.");

    // Configuration: Define target channel and file paths for persistence
    let target_channel = "alfa_investments"; // Channel username to monitor
    let checkpoint_file = "checkpoint.json"; // Tracks last processed message
    let messages_file = "messages.json"; // Archive of all collected messages

    // Load or initialize application state from persistent storage
    let mut checkpoint = Checkpoint::load_or_create(target_channel, checkpoint_file)?;
    let mut existing_messages = load_existing_messages(messages_file)?;

    println!(
        "Last check: {} (Message ID: {})",
        checkpoint.last_check_date, checkpoint.last_message_id
    );

    // Search through user's dialogs to find the target channel
    // We need to find the channel object to retrieve messages from it
    let mut dialogs = client.iter_dialogs();
    let channel = loop {
        if let Some(dialog) = dialogs.next().await? {
            if let Chat::Channel(ch) = dialog.chat() {
                // Match channel by username or title (case-insensitive)
                if ch.username().map_or(false, |u| u == target_channel)
                    || ch
                        .title()
                        .to_lowercase()
                        .contains(&target_channel.to_lowercase())
                {
                    println!(
                        "Found channel: {} (@{})",
                        ch.title(),
                        ch.username().unwrap_or("no username")
                    );
                    break ch.clone();
                }
            }
        } else {
            // Channel not found - user might not have joined it
            eprintln!(
                "Channel '{}' not found. Make sure you've joined it.",
                target_channel
            );
            return Ok(());
        }
    };

    // Begin message retrieval and processing
    println!("Retrieving messages from: {}", channel.title());
    let mut messages = client.iter_messages(&channel); // Iterator over channel messages
    let mut latest_message_id = checkpoint.last_message_id;
    let mut new_messages_count = 0;
    // Create a HashSet for O(1) duplicate checking performance
    let mut all_message_ids: std::collections::HashSet<i32> =
        existing_messages.iter().map(|m| m.id).collect();

    // Process each message from the channel (newest first)
    while let Some(message) = messages.next().await? {
        // Skip messages we've already processed in previous runs
        if message.id() <= checkpoint.last_message_id {
            continue;
        }

        // Skip duplicates (shouldn't happen but extra safety)
        if all_message_ids.contains(&message.id()) {
            continue;
        }

        // Create our simplified message structure for archival
        let saved_message = SavedMessage {
            id: message.id(),
            date: message.date(),
            text: message.text().to_string(),
        };

        // Log new message details for monitoring
        println!("New message [ID: {}]: {}", message.id(), message.text());
        println!("Date: {}", message.date());

        // Add to our collections
        existing_messages.push(saved_message);
        all_message_ids.insert(message.id());
        new_messages_count += 1;
        latest_message_id = latest_message_id.max(message.id());

        // Safety limit to prevent overwhelming the system or API limits
        if new_messages_count >= 500 {
            println!("Reached safety limit of 500 new messages.");
            break;
        }
    }

    // Persist new data to disk and update checkpoint for next run
    if new_messages_count > 0 {
        // Save the complete message archive (old + new messages)
        save_messages(&existing_messages, messages_file)?;
        println!(
            "Saved {} new messages to {}. Total messages: {}",
            new_messages_count,
            messages_file,
            existing_messages.len()
        );

        // Update checkpoint so we don't reprocess these messages next time
        checkpoint.last_message_id = latest_message_id;
        checkpoint.last_check_date = Utc::now();
        checkpoint.save(checkpoint_file)?;
        println!("Checkpoint updated to message ID: {}", latest_message_id);
    } else {
        println!("No new messages since last check.");
    }

    Ok(())
}
