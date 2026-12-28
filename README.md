# ES Dynamic Finding Action for Splunk

**Download:** [es-dynamic-finding-action-for-splunk_110.tgz](https://github.com/zmour/dynamic_finding_action_for_splunk/releases/latest)

Version 1.1.0 - Author: Ali Zemour (ali.zemour@gmail.com)

Add the **Dynamic Finding** action to any correlation search. Each result row becomes a finding whose title, status, urgency, owner, MITRE annotations and next steps can use `$result.field$` substitution. Rows can be grouped (one finding per group with a count), and a condition decides whether a finding is created or only a risk event is written.

## Installation
Install from Splunkbase (or *Apps > Install app from file*) on the search head. The app works right after installation: there is nothing to configure, every page detects the data it needs.

Requires **Splunk Enterprise Security** (notable and risk indexes).

## Pages
- **Overview**: what the action created
- **Guide**: how to configure the action

## How to use it
1. Edit a correlation search, *Add action > Dynamic Finding*.
2. Title example: `Suspicious login for $result.user$`.
3. Status and owner accept a literal or a field name (e.g. `owner_field`).
4. Set *Group by* to `user,src` to merge rows.
5. With *Create only when* `severity` = `high`, other rows only add risk to the risk object.

### Alerting
Every alert ships **disabled**. Open *Settings > Searches, reports, and alerts*, enable the ones you need and add actions:
- **Email**: built in, set the recipients.
- **Microsoft Teams**: use the built-in *Webhook* action with a Teams workflow URL.
- **ServiceNow event or incident**: install the *Splunk Add-on for ServiceNow* and add its *ServiceNow Event Integration* or *ServiceNow Incident Integration* action.

### Requirements and compatibility
Splunk Enterprise 9.2+ and Splunk Cloud Platform. The 3D hero panel needs Dashboard Studio support for custom visualizations (Splunk Cloud 10.1.2507+ / Enterprise 10.2+); on older versions only that panel stays empty.

### Support
Developer supported. Contact: ali.zemour@gmail.com

## Third-party software
three.js (MIT), see LICENSES/three.js-LICENSE.txt.

## Release notes

### 1.1.0
- New: tab bar with icons on every page.
- New: 3D flow map with stacked layers, icons, animated flows and incident badges (replaces the rotating graph).
- New icons.

## License

Apache-2.0. Bundled libraries keep their own license.
