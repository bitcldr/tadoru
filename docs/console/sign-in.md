# The Sign-in Page

The Sign-in page shows how people log in who have no password on this server. A provider then says who a
person is. A provider is a service outside this server, such as Authentik, that speaks OpenID Connect. To open
the page, click "Sign-in" in the Settings group of the sidebar. Its address is `/settings/sign-in/`.

This version offers no login at a provider yet. So the settings change nothing on the login page.

Only an administrator sees the page. Another person can open the address. The page then says "Only an
administrator can see this page", and reads nothing.

The header says what the page is for, and names the file `sign-in.toml`. The page reads
the settings at its open. Click "Read again" to read them once more.

## Change the settings

You can only read the settings on this page. To change them, edit `sign-in.toml` on the machine of the server.
[The server manual](../server/configuration.md#sign-intoml-how-people-sign-in) gives each setting with its range.
The API can change them too, with your password again.

## Register this server at the provider

A provider sends the browser back only to an address that it knows. The part "For the provider" shows this
address in "Callback address":

1. Click "Copy". If the browser cannot copy, select the text and copy it by hand.
2. Register the address at the provider, letter by letter.

The address starts with the value of "Where people open the console". If this setting has no value, the page
says so. The link then opens the setting on the page This node. You write it in `node.toml`
([The address of the console](../server/configuration.md#the-address-of-the-console)).

## Read the settings of the provider

If `sign-in.toml` names no provider, the page says "No provider". The settings then show only where the file
or the server holds something else, such as other scopes or a client secret, or where the search box opened
one of them.

The settings have three parts. The button beside a label opens the help of the setting. The gray name beside it
is the name of the setting in `sign-in.toml`, such as `oidc.issuer`. This is the key `issuer` in the table
`[oidc]`. Where a setting takes one of a few words, the word of the file follows in gray too, such as `off`
for "Nobody".

"Provider" says which provider it is:

- "Login at the provider": "On" or "Off".
- "Name of the provider": the name on the button of the login page.
- "Issuer": the address that the provider writes in its tokens.
- "Metadata address": where the provider describes itself. "Not set" means the usual place below the issuer.
- "Client ID": the name of this server at the provider.
- "How this server proves itself": where a request holds the client secret, in its header or in its body.
- "Client secret": the state of the secret, and never its value.

"What a login asks for" has the scopes, and the claim that holds the groups of a person.

"Who gets in" has two settings:

- "Who gets a new account": "Nobody", "People of a mapped group" or "Everybody".
- "Days that a login there counts": after this time, the person logs in at the provider again.

## The client secret

The client secret is the password that this server shows to the provider. The page gives its state in one of
these ways:

- "Not set": the server has no client secret.
- "Set": the secret belongs to the provider of these settings.
- "Set, but not for this provider, so the server does not send it. Write it again.": the issuer, the client ID
  or the metadata address changed after somebody wrote the secret. Or somebody wrote the secret before the
  issuer and the client ID were set, so it belongs to no provider.
- "Set, but the server cannot read it. Write it again.": the file of the secret is there and does not read.

The server keeps the secret for the provider that is set when you write it. So write it in this order:

1. Set the issuer and the client ID in `sign-in.toml`.
2. Run `tadoru secret set oidc_client_secret` on the machine of the server
   ([`tadoru secret`](../server/cli.md#tadoru-secret)).
3. Click "Read again". The page says "Set".
