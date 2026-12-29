use serde_json::{Value, json};

use crate::spaceship::{SpaceshipClient, normalize_domain, percent_encode};
use crate::tools::{
    arg_bool, arg_f64, arg_str, execute_domain_register, execute_domain_renew,
    execute_domain_restore,
};

pub fn handle_transfers(client: &SpaceshipClient, args: &Value) -> Result<Value, String> {
    let action = arg_str(args, "action").ok_or("Missing 'action' for transfers tool")?;
    let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
    let dry_run = arg_bool(args, "dryRun").unwrap_or(false);

    match action {
        "get" => {
            let res = client.request(
                "GET",
                &format!("/domains/{}/transfer", percent_encode(&domain)),
                &[],
                None,
            )?;
            Ok(res.body)
        }
        "get_auth_code" => {
            client
                .policy()
                .check_domain_scope("transfers.get_auth_code", &domain)?;
            let res = client.request(
                "GET",
                &format!("/domains/{}/transfer/auth-code", percent_encode(&domain)),
                &[],
                None,
            )?;
            Ok(res.body)
        }
        "create" => {
            let est = arg_f64(args, "estimatedCostUsd");
            client.policy().check_transfer(&domain, est)?;
            let auth_code = arg_str(args, "authCode").ok_or("Missing 'authCode'")?;
            let auto_renew = arg_bool(args, "autoRenew").unwrap_or(false);
            let privacy = args
                .get("privacyProtection")
                .cloned()
                .unwrap_or_else(|| json!({ "level": "high", "userConsent": true }));
            let contacts = args.get("contacts").ok_or("Missing 'contacts' object")?;
            let payload = json!({
                "autoRenew": auto_renew,
                "privacyProtection": privacy,
                "contacts": contacts,
                "authCode": auth_code,
            });
            if dry_run {
                return Ok(json!({ "dryRun": true, "domain": domain, "payload": payload }));
            }
            let res = client.request(
                "POST",
                &format!("/domains/{}/transfer", percent_encode(&domain)),
                &[],
                Some(&payload),
            )?;
            Ok(json!({
                "domain": domain,
                "status": res.status,
                "asyncOperationId": res.async_operation_id,
                "response": res.body,
            }))
        }
        other => Err(format!("Unknown transfers action: '{other}'")),
    }
}

pub fn handle_contacts(client: &SpaceshipClient, args: &Value) -> Result<Value, String> {
    let action = arg_str(args, "action").ok_or("Missing 'action' for contacts tool")?;
    let dry_run = arg_bool(args, "dryRun").unwrap_or(false);
    match action {
        "get" => {
            let id = arg_str(args, "contactId")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or("Missing 'contactId'")?;
            let res = client.request(
                "GET",
                &format!("/contacts/{}", percent_encode(id)),
                &[],
                None,
            )?;
            Ok(res.body)
        }
        "save" => {
            client.policy().check_mutation("contacts.save", None)?;
            let contact = args.get("contact").ok_or("Missing 'contact' object")?;
            if dry_run {
                return Ok(
                    json!({ "dryRun": true, "action": "contacts.save", "contact": contact }),
                );
            }
            let res = client.request("PUT", "/contacts", &[], Some(contact))?;
            Ok(res.body)
        }
        "save_attributes" => {
            client
                .policy()
                .check_mutation("contacts.save_attributes", None)?;
            let attrs = args
                .get("attributes")
                .ok_or("Missing 'attributes' object")?;
            if dry_run {
                return Ok(
                    json!({ "dryRun": true, "action": "contacts.save_attributes", "attributes": attrs }),
                );
            }
            let res = client.request("PUT", "/contacts/attributes", &[], Some(attrs))?;
            Ok(res.body)
        }
        other => Err(format!("Unknown contacts action: '{other}'")),
    }
}

pub fn handle_account(client: &SpaceshipClient, args: &Value) -> Result<Value, String> {
    let action = arg_str(args, "action").ok_or("Missing 'action' for account tool")?;
    match action {
        "async_operation" => {
            let op_id = arg_str(args, "operationId")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or("Missing 'operationId'")?;
            let res = client.request(
                "GET",
                &format!("/async-operations/{}", percent_encode(op_id)),
                &[],
                None,
            )?;
            Ok(res.body)
        }
        "security_policy" => Ok(client.policy().summary()),
        other => Err(format!("Unknown account action: '{other}'")),
    }
}

pub fn handle_billing(client: &SpaceshipClient, args: &Value) -> Result<Value, String> {
    let action = arg_str(args, "action").ok_or("Missing 'action' for billing tool")?;
    match action {
        "domain_register" => execute_domain_register(client, args),
        "domain_renew" => execute_domain_renew(client, args),
        "domain_restore" => execute_domain_restore(client, args),
        "domain_transfer" => {
            let mut next = args.clone();
            next["action"] = json!("create");
            handle_transfers(client, &next)
        }
        other => Err(format!("Unknown billing action: '{other}'")),
    }
}
