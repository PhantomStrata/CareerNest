declare module 'xss-clean' {
  import { RequestHandler } from 'express'
  function xssClean(): RequestHandler
  export = xssClean
}

declare module 'hpp' {
  import { RequestHandler } from 'express'
  
  interface HppOptions {
    whitelist?: string[]
    checkBody?: boolean
    checkQuery?: boolean
  }
  
  function hpp(options?: HppOptions): RequestHandler
  export = hpp
}
