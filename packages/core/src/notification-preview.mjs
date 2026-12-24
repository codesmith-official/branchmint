// @ts-check
/** @typedef {import('./notification-settings.mjs').NotificationSettings['recipients'][number]['channel']} Channel */
/** Prevent mention syntax and control characters from propagating into message previews.
 * @param {string} value
 */
export function plain(value){return value.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g,' ').replace(/</g,'‹').replace(/>/g,'›').replace(/@(everyone|here|channel|all)\b/gi,'＠$1')}
/** @param {string} value @param {number} limit */
function bound(value,limit){return value.length<=limit?value:value.slice(0,limit-19)+'\n[Preview truncated]'}
/**
 * Provider-shaped payload previews only. No transport, URL, credentials or
 * actionable approval button is present; delivery is a separate release gate.
 * @param {Channel} channel
 * @param {string} subject
 * @param {string} text
 */
export function renderChannelPreview(channel,subject,text){
 const title=bound(plain(subject).replace(/[\r\n\t]+/g,' '),150),body=bound(plain(text),3800);
 switch(channel){
  case 'email':return {subject:title,text:body};
  case 'slack':return {text:body,mrkdwn:false,link_names:false,unfurl_links:false,unfurl_media:false};
  case 'teams':return {type:'message',attachments:[{contentType:'application/vnd.microsoft.card.adaptive',content:{$schema:'http://adaptivecards.io/schemas/adaptive-card.json',type:'AdaptiveCard',version:'1.2',body:[{type:'TextBlock',text:title,weight:'Bolder',wrap:true},{type:'TextBlock',text:body,wrap:true}]}}]};
  case 'google_chat':return {text:body};
  case 'discord':return {content:bound(body,1900),allowed_mentions:{parse:[]}};
  case 'telegram':return {text:body,link_preview_options:{is_disabled:true}};
  case 'mattermost':case 'rocket_chat':case 'webex':return {text:body};
  case 'matrix':return {msgtype:'m.text',body};
  case 'custom_webhook':return {type:'branchmint.notification.preview',subject:title,text:body};
 }
}
