// @ts-check
import {createRequire} from 'node:module';
import {z} from 'zod';
import {plain} from './notification-preview.mjs';
import {publicHostname,publicIpv4,resolvePublicIpv4} from './public-network.mjs';

/** @typedef {import('./notification-settings.mjs').NotificationSettings['recipients'][number]} Recipient */
/** @typedef {import('./notification-delivery.mjs').Transport} Transport */
const email=z.email().max(200);
const schema=z.strictObject({
 host:z.string().max(253).refine(publicHostname),port:z.union([z.literal(465),z.literal(587)]),
 user:z.string().min(1).max(200).regex(/^[^\x00-\x1f\x7f]+$/),password:z.string().min(1).max(1024).regex(/^[^\x00-\x1f\x7f]+$/),from:email
});
/** @param {Recipient} recipient @param {unknown} secret */
export function smtpConnection(recipient,secret){
 if(recipient.channel!=='email'||!email.safeParse(recipient.destination).success||typeof secret!=='string'||secret.length>4096)throw new Error('Invalid SMTP connection.');
 let data;try{data=JSON.parse(secret)}catch{throw new Error('Invalid SMTP connection.')}
 const parsed=schema.safeParse(data);if(!parsed.success)throw new Error('SMTP requires public hostname, port 465/587, username, password and From address.');return parsed.data;
}
/** @typedef {z.output<typeof schema>} SmtpConfig */
/** @param {SmtpConfig} c @param {string} ip */
export function smtpOptions(c,ip){
 if(!publicIpv4(ip)||!publicHostname(c.host))throw new Error('Unsafe SMTP endpoint.');
 return {host:ip,port:c.port,secure:c.port===465,requireTLS:c.port===587,ignoreTLS:false,tls:{servername:c.host,rejectUnauthorized:true,minVersion:'TLSv1.2'},auth:{user:c.user,pass:c.password},disableFileAccess:true,disableUrlAccess:true,logger:false,debug:false,pool:false,connectionTimeout:8000,greetingTimeout:5000,socketTimeout:10000,dnsTimeout:5000};
}
/** @typedef {{accepted?:unknown,rejected?:unknown}} SendResult */
/** @typedef {{sendMail:(message:{from:string,to:string,subject:string,text:string,disableFileAccess:boolean,disableUrlAccess:boolean})=>Promise<SendResult>,close:()=>void}} SmtpClient */
/** @typedef {(options:ReturnType<typeof smtpOptions>)=>SmtpClient} MakeClient */
const require=createRequire(import.meta.url);
/** @type {MakeClient} */
const createClient=options=>require('nodemailer').createTransport(options);
/** @param {unknown} error @returns {Awaited<ReturnType<Transport>>} */
function smtpFailure(error){
 if(!error||typeof error!=='object')return {status:'unknown'};
 const e=/** @type {Record<string,unknown>} */(error);
 // Explicit server refusal only, never network disconnect/timeouts after DATA.
 if(typeof e.responseCode==='number'&&Number.isInteger(e.responseCode)&&typeof e.command==='string'&&/^(?:AUTH(?: [A-Z]+)?|MAIL FROM|RCPT TO|DATA)$/i.test(e.command)){
  if(e.responseCode>=400&&e.responseCode<500)return {status:'retryable_not_sent'};
  if(e.responseCode>=500&&e.responseCode<600)return {status:'permanent_not_sent'};
 }
 return {status:'unknown'};
}
/** @param {{resolve:(recipient:Recipient)=>string}} vault @param {MakeClient} [factory] @param {(host:string)=>Promise<string[]>} [resolver] @returns {Transport} */
export function createSmtpTransport(vault,factory=createClient,resolver){
 return async req=>{
  let config,subject,body,ip;
  try{
   config=smtpConnection(req.recipient,vault.resolve(req.recipient));
   const data=/** @type {Record<string,unknown>} */(req.payload);
   if(typeof data.subject!=='string'||data.subject.length>150||/[\r\n\x00-\x1f]/.test(data.subject)||typeof data.text!=='string'||data.text.length>3800)throw new Error('Invalid mail payload.');
   subject=plain(data.subject);body=plain(data.text);
   ip=await resolvePublicIpv4(config.host,resolver);
  }catch{return {status:'permanent_not_sent'}}
  if(req.signal.aborted)return {status:'unknown'};
  /** @type {SmtpClient|undefined} */ let client;
  const close=()=>{try{client?.close()}catch{/* never log provider errors */}};
  try{
   client=factory(smtpOptions(config,ip));req.signal.addEventListener('abort',close,{once:true});
   const result=await client.sendMail({from:config.from,to:req.recipient.destination,subject,text:body,disableFileAccess:true,disableUrlAccess:true});
   if(req.signal.aborted)return {status:'unknown'};
   const accepted=Array.isArray(result.accepted)?result.accepted:[],rejected=Array.isArray(result.rejected)?result.rejected:[];
   if(accepted.length===1&&typeof accepted[0]==='string'&&accepted[0].toLowerCase()===req.recipient.destination.toLowerCase()&&rejected.length===0)return {status:'accepted'};
   if(accepted.length===0&&rejected.length===1&&typeof rejected[0]==='string'&&rejected[0].toLowerCase()===req.recipient.destination.toLowerCase())return {status:'permanent_not_sent'};
   return {status:'unknown'};
  }catch(error){return smtpFailure(error)}finally{req.signal.removeEventListener('abort',close);close()}
 };
}
