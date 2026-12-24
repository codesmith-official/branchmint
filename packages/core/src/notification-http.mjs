// @ts-check
import {z} from 'zod';
import {plain} from './notification-preview.mjs';
import {publicHostname,pinnedHttps} from './public-network.mjs';

/** @typedef {import('./notification-settings.mjs').NotificationSettings['recipients'][number]} Recipient */
/** @typedef {import('./notification-delivery.mjs').DispatchRequest} DispatchRequest */
/** @typedef {import('./notification-delivery.mjs').Transport} Transport */
export const HTTP_CHANNELS=/** @type {const} */(['slack','teams','google_chat','discord','telegram','webex','mattermost','rocket_chat','matrix','custom_webhook']);
const provider=z.enum(HTTP_CHANNELS);
const customChannels=new Set(['mattermost','rocket_chat','matrix','custom_webhook']);
const bearer=z.string().min(12).max(2048).regex(/^[A-Za-z0-9._~+/=-]+$/);
/** @param {unknown} secret */
function matrixConfig(secret){let data;try{data=JSON.parse(String(secret))}catch{throw new Error('Invalid Matrix connection.')}const parsed=z.strictObject({homeserver:z.string().max(2048),accessToken:bearer,unencryptedRoom:z.literal(true)}).safeParse(data);if(!parsed.success)throw new Error('Invalid Matrix connection.');return parsed.data}
/** @param {string} channel */
export function supportsHttpChannel(channel){return provider.safeParse(channel).success}
/** @param {URL} url @param {string[]} required @param {string[]} allowed */
function queryValid(url,required,allowed){const keys=[...url.searchParams.keys()];return new Set(keys).size===keys.length&&keys.every(k=>allowed.includes(k))&&required.every(k=>Boolean(url.searchParams.get(k)))}
/** @param {Recipient} recipient @param {unknown} value */
export function providerEndpoint(recipient,value){
 if(typeof value!=='string'||!value||value.length>4096||!supportsHttpChannel(recipient.channel))throw new Error('Invalid or unsupported provider connection.');
 if(recipient.channel==='webex'){if(!bearer.safeParse(value).success||!/^[A-Za-z0-9_+/=-]{12,200}$/.test(recipient.destination))throw new Error('Invalid Webex connection.');return new URL('https://webexapis.com/v1/messages')}
 if(recipient.channel==='matrix'){
  if(!/^![^\s:\x00-\x1f]+(?::[A-Za-z0-9.-]+(?::\d+)?)?$/.test(recipient.destination))throw new Error('Invalid Matrix room ID.');
  value=matrixConfig(value).homeserver;
 }
 if(typeof value!=='string'||/[\s\x00-\x1f\x7f]/.test(value))throw new Error('Invalid provider connection.');
 if(recipient.channel==='telegram'){
  if(!/^\d{3,20}:[A-Za-z0-9_-]{20,200}$/.test(value)||!(/^-?\d{1,20}$/.test(recipient.destination)||/^@[A-Za-z0-9_]{5,64}$/.test(recipient.destination)))throw new Error('Invalid Telegram connection.');
  return new URL('https://api.telegram.org/bot'+value+'/sendMessage');
 }
 /** @type {URL} */ let url;
 try{url=new URL(value)}catch{throw new Error('Invalid provider connection.')}
 if(url.protocol!=='https:'||url.username||url.password||url.port||url.hash||!value.startsWith('https://')||/[\\]/.test(value))throw new Error('Invalid HTTPS provider connection.');
 const host=url.hostname,p=url.pathname;
 let valid=false;
 if(recipient.channel==='slack')valid=host==='hooks.slack.com'&&/^\/services\/[A-Za-z0-9]+\/[A-Za-z0-9]+\/[A-Za-z0-9_-]{12,200}$/.test(p)&&!url.search;
 if(recipient.channel==='google_chat')valid=host==='chat.googleapis.com'&&/^\/v1\/spaces\/[A-Za-z0-9_-]+\/messages$/.test(p)&&queryValid(url,['key','token'],['key','token']);
 if(recipient.channel==='discord'){
  valid=host==='discord.com'&&/^\/api\/(?:v10\/)?webhooks\/\d{10,25}\/[A-Za-z0-9_-]{20,200}$/.test(p)&&queryValid(url,[],['wait']);
  if(valid){url.search='';url.searchParams.set('wait','true')}
 }
 if(recipient.channel==='teams'){
  // Only SAS-signed approved Workflows trigger URLs, not retired Office connectors.
  const modern=/^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.environment\.api\.powerplatform\.com$/.test(host)&&/^\/powerautomate\/automations\/direct\/(?:cu\/\d+\/)?workflows\/[a-zA-Z0-9-]+\/triggers\/manual\/paths\/invoke$/.test(p);
  const legacy=/^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.logic\.azure\.com$/.test(host)&&/^\/workflows\/[a-zA-Z0-9-]+\/triggers\/manual\/paths\/invoke$/.test(p);
  valid=(modern||legacy)&&queryValid(url,['api-version','sp','sv','sig'],['api-version','sp','sv','sig'])&&url.searchParams.get('sp')==='/triggers/manual/run';
 }
 if(recipient.channel==='mattermost')valid=publicHostname(host)&&/^\/hooks\/[A-Za-z0-9_-]{12,200}$/.test(p)&&!url.search;
 if(recipient.channel==='rocket_chat')valid=publicHostname(host)&&/^\/hooks\/[A-Za-z0-9_-]{8,200}\/[A-Za-z0-9_-]{12,200}$/.test(p)&&!url.search;
 if(recipient.channel==='matrix')valid=publicHostname(host)&&p==='/'&&!url.search;
 if(recipient.channel==='custom_webhook')valid=publicHostname(host)&&p.length>1&&p.length<=2048;
 if(!valid)throw new Error('Provider endpoint is not approved.');
 return url;
}
/** @param {unknown} value @param {number} max */
function text(value,max){if(typeof value!=='string'||!value.trim()||value.length>max)throw new Error('Invalid message payload.');return plain(value)}
/** @param {DispatchRequest} req */
function providerBody(req){
 const data=/** @type {Record<string,unknown>} */(req.payload);
 switch(req.recipient.channel){
  case 'slack':return {text:text(data.text,3800),mrkdwn:false,link_names:false,unfurl_links:false,unfurl_media:false};
  case 'google_chat':return {text:text(data.text,3800)};
  case 'discord':return {content:text(data.content,1900),allowed_mentions:{parse:[]}};
  case 'telegram':return {chat_id:req.recipient.destination,text:text(data.text,3800),link_preview_options:{is_disabled:true}};
  case 'mattermost':case 'rocket_chat':return {text:text(data.text,3800)};
  case 'webex':return {roomId:req.recipient.destination,text:text(data.text,3800)};
  case 'matrix':return {msgtype:'m.text',body:text(data.body,3800)};
  case 'custom_webhook':return {type:'branchmint.notification',subject:text(data.subject,150),text:text(data.text,3800)};
  case 'teams':{
   const schema=z.object({attachments:z.array(z.object({content:z.object({body:z.array(z.object({text:z.string()})).length(2)})})).length(1)});
   const parsed=schema.parse(data),blocks=parsed.attachments[0]?.content.body;
   return {type:'message',attachments:[{contentType:'application/vnd.microsoft.card.adaptive',content:{$schema:'http://adaptivecards.io/schemas/adaptive-card.json',type:'AdaptiveCard',version:'1.2',body:[{type:'TextBlock',text:text(blocks?.[0]?.text,150),weight:'Bolder',wrap:true},{type:'TextBlock',text:text(blocks?.[1]?.text,3800),wrap:true}]}}]};
  }
  default:throw new Error('Unsupported provider.');
 }
}
/** @param {Response} response */
async function boundedBody(response){
 if(!response.body)return '';
 const reader=response.body.getReader(),chunks=[];let size=0;
 try{while(true){const {done,value}=await reader.read();if(done)break;size+=value.byteLength;if(size>65536){await reader.cancel();throw new Error('Provider response too large.')}chunks.push(Buffer.from(value))}}
 finally{reader.releaseLock()}
 return Buffer.concat(chunks).toString('utf8');
}
/** @param {string} raw */
function parseObject(raw){try{const v=JSON.parse(raw);return v&&typeof v==='object'&&!Array.isArray(v)?v:{}}catch{return {}}}
/** @param {Response} response @param {string} raw */
function retryAfter(response,raw){
 const header=response.headers.get('retry-after'),obj=parseObject(raw);const seconds=header&&/^\d+(?:\.\d+)?$/.test(header)?Number(header):Number(obj.retry_after??obj.parameters?.retry_after);
 return Number.isFinite(seconds)&&seconds>=0?Math.min(86400000,Math.ceil(seconds*1000)):0;
}
/** @param {Recipient['channel']} channel @param {Response} response @param {string} raw @returns {Awaited<ReturnType<Transport>>} */
function classify(channel,response,raw){
 if(channel==='custom_webhook'&&!response.ok)return {status:'unknown'}; // arbitrary handler may have acted before responding
 if(response.status===429)return {status:'retryable_not_sent',retryAfterMs:retryAfter(response,raw)};
 if([400,401,403,404,410,413,422].includes(response.status))return {status:'permanent_not_sent'};
 if(!response.ok)return {status:'unknown'};
 const json=parseObject(raw);
 if(channel==='slack'&&response.status===200&&raw.trim()==='ok')return {status:'accepted'};
 if(channel==='google_chat'&&typeof json.name==='string'&&json.name.startsWith('spaces/')&&json.name.includes('/messages/'))return {status:'accepted'};
 if(channel==='discord'&&typeof json.id==='string'&&/^\d+$/.test(json.id))return {status:'accepted'};
 if(channel==='telegram'&&json.ok===true&&Number.isSafeInteger(json.result?.message_id)&&json.result.message_id>0)return {status:'accepted'};
 if(channel==='mattermost'&&response.status===200&&raw.trim()==='ok')return {status:'accepted'};
 if(channel==='rocket_chat'&&json.success===true)return {status:'accepted'};
 if(channel==='webex'&&typeof json.id==='string'&&json.id.length>0)return {status:'accepted'};
 if(channel==='matrix'&&typeof json.event_id==='string'&&json.event_id.startsWith('$'))return {status:'accepted'};
 if(channel==='custom_webhook'&&response.ok)return {status:'accepted'};
 if(channel==='teams'&&(response.status===200||response.status===202))return {status:'accepted'}; // workflow accepted, not proof of Teams post
 return {status:'unknown'};
}
/**
 * Network transport is deliberately not exposed through MCP or automatic scheduler.
 * A credential resolver must bind secrets to the exact approved recipient.
 * @param {{resolve:(recipient:Recipient)=>string}} vault
 * @param {typeof fetch} [http]
 * @param {(url:URL,init:RequestInit)=>Promise<Response>} [customHttp]
 * @returns {Transport}
 */
export function createHttpTransport(vault,http=fetch,customHttp=pinnedHttps){
 return async req=>{
  let endpoint,body,method='POST';const headers={'content-type':'application/json','accept':'application/json,text/plain'};
  try{
   const secret=vault.resolve(req.recipient),channel=req.recipient.channel;
   endpoint=providerEndpoint(req.recipient,secret);body=providerBody(req);
   if(channel==='webex')Object.assign(headers,{authorization:'Bearer '+secret});
   if(channel==='matrix'){
    const c=matrixConfig(secret);if(!/^[a-zA-Z0-9_-]{1,128}$/.test(req.attemptId))throw new Error('Invalid Matrix transaction ID.');
    endpoint.pathname='/_matrix/client/v3/rooms/'+encodeURIComponent(req.recipient.destination)+'/send/m.room.message/'+encodeURIComponent(req.attemptId);method='PUT';Object.assign(headers,{authorization:'Bearer '+c.accessToken});
   }
  }
  catch{return {status:'permanent_not_sent'}}
  if(req.signal.aborted)return {status:'unknown'};
  try{
   const transport=customChannels.has(req.recipient.channel)?customHttp:http;
   const response=await transport(endpoint,{method,headers,body:JSON.stringify(body),signal:req.signal,redirect:'error',credentials:'omit',cache:'no-store'});
   // Do not retry redirects, network errors or server errors: they may have accepted the post.
   return classify(req.recipient.channel,response,await boundedBody(response));
  }catch{return {status:'unknown'}}
 };
}
