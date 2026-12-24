// @ts-check
import {resolve4} from 'node:dns/promises';
import {BlockList,isIPv4} from 'node:net';
import https from 'node:https';
import tls from 'node:tls';

const blocked=new BlockList();
for(const [network,bits] of /** @type {[string,number][]} */([
 ['0.0.0.0',8],['10.0.0.0',8],['100.64.0.0',10],['127.0.0.0',8],['169.254.0.0',16],
 ['172.16.0.0',12],['192.0.0.0',24],['192.0.2.0',24],['192.88.99.0',24],['192.168.0.0',16],
 ['198.18.0.0',15],['198.51.100.0',24],['203.0.113.0',24],['224.0.0.0',4],['240.0.0.0',4]
]))blocked.addSubnet(network,bits,'ipv4');
/** @param {string} host */
export function publicHostname(host){
 return typeof host==='string'&&host.length<=253&&/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$/i.test(host)&&!isIPv4(host)&&!/(?:^|\.)(?:localhost|local|internal|lan|home|onion|arpa)$/i.test(host);
}
/** @param {string} ip */
export function publicIpv4(ip){return isIPv4(ip)&&!blocked.check(ip,'ipv4')}
/** @param {string} host @param {(host:string)=>Promise<string[]>} [resolver] */
export async function resolvePublicIpv4(host,resolver=resolve4){
 if(!publicHostname(host))throw new Error('A public DNS hostname is required.');
 const addresses=await resolver(host);
 if(!addresses.length||addresses.length>64||addresses.some(a=>!publicIpv4(a)))throw new Error('Public IPv4 resolution required; private/reserved or mixed DNS answers refused.');
 const ip=addresses[0];if(!ip)throw new Error('No public IPv4 address.');return ip;
}
/** @param {URL} url @param {string} ip @param {RequestInit} init */
export function pinnedOptions(url,ip,init){
 if(url.protocol!=='https:'||url.port||url.username||url.password||url.hash||!publicHostname(url.hostname)||!publicIpv4(ip)||!['POST','PUT'].includes(String(init.method)))throw new Error('Unsafe HTTPS connection.');
 const headers=new Headers(init.headers);headers.set('host',url.hostname);
 return {hostname:ip,servername:url.hostname,port:443,path:url.pathname+url.search,method:init.method,headers:Object.fromEntries(headers),agent:/** @type {const} */(false),rejectUnauthorized:true,minVersion:/** @type {const} */('TLSv1.2'),checkServerIdentity:(/** @type {string} */ _host,/** @type {import('node:tls').PeerCertificate} */ cert)=>tls.checkServerIdentity(url.hostname,cert),signal:init.signal??undefined};
}
/** Public IPv4 pinned HTTPS for user-configured webhook hosts. No redirect handling or proxy fallback.
 * @param {URL} url @param {RequestInit} init
 * @param {(host:string)=>Promise<string[]>} [resolver]
 * @returns {Promise<Response>}
 */
export async function pinnedHttps(url,init,resolver=resolve4){
 const ip=await resolvePublicIpv4(url.hostname,resolver),options=pinnedOptions(url,ip,init);
 if(init.signal?.aborted)throw new Error('Request aborted.');
 if(typeof init.body!=='string'||Buffer.byteLength(init.body)>32768)throw new Error('Invalid request body.');
 return await new Promise((resolve,reject)=>{
  const req=https.request(options,response=>{
   /** @type {Buffer[]} */ const chunks=[];let size=0;
   response.on('data',chunk=>{size+=chunk.length;if(size>65536){response.destroy();reject(new Error('Response too large.'));return}chunks.push(Buffer.from(chunk))});
   response.on('error',reject);
   response.on('end',()=>{try{const status=response.statusCode;if(!status)throw new Error('Missing HTTP status.');const headers=new Headers();for(const [k,v] of Object.entries(response.headers))if(typeof v==='string')headers.set(k,v);
    resolve(new Response([204,205,304].includes(status)?null:Buffer.concat(chunks),{status,headers}))}catch(e){reject(e)}});
  });
  req.on('error',reject);req.setTimeout(12000,()=>req.destroy(new Error('HTTPS timeout.')));req.end(init.body);
 });
}
