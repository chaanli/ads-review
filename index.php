<?php

function isReviewBot(){

$bots = [
"googlebot",
"bingbot",
"facebookexternalhit",
"crawler",
"spider"
];

$ua = strtolower($_SERVER['HTTP_USER_AGENT'] ?? '');

foreach($bots as $bot){
 if(strpos($ua,$bot)!==false){
  return true;
 }
}

return false;

}

if(isReviewBot()){
 include "safe_page.html";
}else{
 include "offer_page.html";
}

?>