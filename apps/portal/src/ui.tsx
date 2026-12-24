import {useEffect,useRef,type ReactNode} from 'react';
import {Icon} from './Icon';
export const fmtTime=(ms?:number)=>ms?new Date(ms).toLocaleString([], {month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'}):'Not checked';
export const shortPath=(p:string)=>p.replaceAll('\\','/');
export const niceCategory=(v:string)=>({dependencies:'Dependencies',devDependencies:'Dev dependencies',overrides:'Overrides',optionalDependencies:'Optional',peerDependencies:'Peer dependencies'}[v]||v);
export const intervalLabel=(h:number)=>h===168?'Weekly':h===24?'Every day':h===1?'Every hour':'Every '+h+' hours';
export const err=(e:unknown)=>e instanceof Error?e.message:String(e);
export function Button({children,icon,onClick,disabled=false,kind='secondary'}:{children:ReactNode;icon?:string;onClick?:()=>void;disabled?:boolean;kind?:'primary'|'secondary'|'ghost'|'danger'}){
 return <button type="button" className={'button '+kind} onClick={onClick} disabled={disabled}>{icon&&<Icon name={icon} size={17}/>}<span>{children}</span></button>;
}
export function Modal({title,subtitle,onClose,children,footer}:{title:string;subtitle?:string;onClose:()=>void;children:ReactNode;footer?:ReactNode}){
 const box=useRef<HTMLElement>(null),close=useRef(onClose);close.current=onClose;
 useEffect(()=>{const previous=document.activeElement instanceof HTMLElement?document.activeElement:null;const root=box.current;const focusables=()=>Array.from(root?.querySelectorAll<HTMLElement>('button:not([disabled]),input:not([disabled]),select:not([disabled]),a[href],textarea:not([disabled]),[tabindex="0"]')||[]).filter(el=>el.getClientRects().length>0);focusables()[0]?.focus();
 const f=(e:KeyboardEvent)=>{if(e.key==='Escape'){close.current();return}if(e.key==='Tab'){const list=focusables(),first=list[0],last=list.at(-1);if(e.shiftKey&&document.activeElement===first&&last){e.preventDefault();last.focus()}else if(!e.shiftKey&&document.activeElement===last&&first){e.preventDefault();first.focus()}}};window.addEventListener('keydown',f);return()=>{window.removeEventListener('keydown',f);previous?.focus()}},[]);
 return <div className="modal-backdrop" onMouseDown={e=>{if(e.target===e.currentTarget)onClose()}}><section ref={box} className="modal" role="dialog" aria-modal="true" aria-label={title}><header className="modal-head"><div><h2>{title}</h2>{subtitle&&<p>{subtitle}</p>}</div><button className="icon-button" aria-label="Close" onClick={onClose}><Icon name="close"/></button></header><div className="modal-body">{children}</div>{footer&&<footer className="modal-footer">{footer}</footer>}</section></div>;
}
export function Field({label,children,hint}:{label:string;children:ReactNode;hint?:string}){return <label className="field"><span>{label}</span>{children}{hint&&<small>{hint}</small>}</label>}
export function Toggle({checked,onChange,title,detail}:{checked:boolean;onChange:(v:boolean)=>void;title:string;detail?:string}){return <label className="toggle-row"><div><strong>{title}</strong>{detail&&<small>{detail}</small>}</div><input className="toggle-input" type="checkbox" checked={checked} onChange={e=>onChange(e.target.checked)}/><span className="switch" aria-hidden="true"/></label>}
