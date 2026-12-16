import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Shield, Lock, Mail, User, ArrowLeft } from 'lucide-react';
import { useAuth } from '../context/AuthContext';

export default function AuthPage() {
    const [isLogin, setIsLogin] = useState(true);
    const [name, setName] = useState('');
    const [email, setEmail] = useState('');
    const [password, setPassword] = useState('');
    const [error, setError] = useState('');
    const navigate = useNavigate();
    const { login, register } = useAuth();

    const handleSubmit = async (e) => {
        e.preventDefault();
        setError('');
        
        try {
            if (isLogin) {
                await login({ email, password });
            } else {
                await register({ name, email, password });
            }
            navigate('/app/dashboard');
        } catch (err) {
            setError(err.message || "Authentication failed");
        }
    };

    const primaryColor = '#288760';

    return (
        <div className="min-h-screen bg-[#050D0A] selection:bg-[#288760]/30 flex items-center justify-center p-4 font-outfit relative overflow-hidden">
            {/* Abstract Background Pattern */}
            <div className="absolute inset-0 pointer-events-none z-0 overflow-hidden flex items-center justify-center opacity-30">
                <div className={`w-[120%] h-[120%] bg-[linear-gradient(45deg,transparent_25%,rgba(255,255,255,0.03)_25%,rgba(255,255,255,0.03)_50%,transparent_50%,transparent_75%,rgba(255,255,255,0.03)_75%,rgba(255,255,255,0.03)_100%)] bg-[length:100px_100px] animate-[scanline_20s_linear_infinite]`} style={{ color: primaryColor, filter: `drop-shadow(0 0 10px ${primaryColor}40)` }}></div>
                <div className="absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[600px] h-[600px] rounded-full blur-[150px] opacity-20" style={{ backgroundColor: primaryColor }}></div>
            </div>

            <div className="w-full max-w-[420px] bg-[#102019] border border-[#1A5140] p-10 relative z-10 shadow-2xl">
                
                {/* Header */}
                <div className="flex flex-col items-center mb-8">
                    <div className="flex items-center gap-3 mb-6">
                        <Shield className="w-8 h-8" style={{ color: primaryColor }} />
                        <span className="text-2xl font-bold font-orbitron tracking-widest text-[#B7E5BA]">
                            ZEROSHIELD AI
                        </span>
                    </div>
                    <h2 className="text-xs font-mono font-bold tracking-[0.2em] uppercase text-[#A8B8AE]">
                        {isLogin ? 'SYSTEM ACCESS' : 'REGISTER ACCESS'}
                    </h2>
                </div>

                {error && <div className="mb-6 p-3 bg-[#0B1712] border border-rose-500/30 text-rose-300 text-sm text-center">{error}</div>}

                <form onSubmit={handleSubmit} className="flex flex-col gap-5">
                    {!isLogin && (
                        <div className="flex flex-col gap-2">
                            <label className="text-[10px] font-bold text-[#A8B8AE] uppercase tracking-widest">NAME</label>
                            <div className="relative">
                                <User className="w-4 h-4 text-[#5CA87C] absolute left-3 top-1/2 -translate-y-1/2" />
                                <input type="text" required value={name} onChange={e=>setName(e.target.value)} 
                                       className="w-full bg-[#09150F] border border-[#1A5140] py-3 pl-10 pr-4 text-[#F1F5F0] placeholder:text-[#A8B8AE] focus:outline-none focus:border-[#5CA87C] focus:shadow-[0_0_0_2px_rgba(92,168,124,0.18),0_0_14px_rgba(40,135,96,0.22)] transition-all text-sm font-medium"
                                       placeholder="Enter your name" />
                            </div>
                        </div>
                    )}
                    
                    <div className="flex flex-col gap-2">
                        <label className="text-[10px] font-bold text-[#A8B8AE] uppercase tracking-widest">EMAIL</label>
                        <div className="relative">
                            <Mail className="w-4 h-4 text-[#5CA87C] absolute left-3 top-1/2 -translate-y-1/2" />
                            <input type="email" required value={email} onChange={e=>setEmail(e.target.value)} 
                                   className="w-full bg-[#09150F] border border-[#1A5140] py-3 pl-10 pr-4 text-[#F1F5F0] placeholder:text-[#A8B8AE] focus:outline-none focus:border-[#5CA87C] focus:shadow-[0_0_0_2px_rgba(92,168,124,0.18),0_0_14px_rgba(40,135,96,0.22)] transition-all text-sm font-medium"
                                   placeholder="Enter your email" />
                        </div>
                    </div>
                    
                    <div className="flex flex-col gap-2">
                        <label className="text-[10px] font-bold text-[#A8B8AE] uppercase tracking-widest">PASSWORD</label>
                        <div className="relative">
                            <Lock className="w-4 h-4 text-[#5CA87C] absolute left-3 top-1/2 -translate-y-1/2" />
                            <input type="password" required value={password} onChange={e=>setPassword(e.target.value)} 
                                   className="w-full bg-[#09150F] border border-[#1A5140] py-3 pl-10 pr-4 text-[#F1F5F0] placeholder:text-[#A8B8AE] focus:outline-none focus:border-[#5CA87C] focus:shadow-[0_0_0_2px_rgba(92,168,124,0.18),0_0_14px_rgba(40,135,96,0.22)] transition-all text-sm font-medium"
                                   placeholder="Enter your password" />
                        </div>
                    </div>

                    <button type="submit" className="mt-4 w-full py-3.5 bg-[#288760] hover:bg-[#337E59] text-[#F1F5F0] hover:shadow-[0_0_18px_rgba(40,135,96,0.38)] focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#B7E5BA] font-bold tracking-widest text-sm transition-all shadow-lg border border-[#5CA87C]">
                        {isLogin ? 'ACCESS SYSTEM' : 'REGISTER'}
                    </button>
                </form>

                <div className="mt-8 flex flex-col items-center gap-6">
                    <p className="text-sm text-[#A8B8AE]">
                        {isLogin ? "Don't have access? " : "Already have access? "}
                        <button onClick={() => setIsLogin(!isLogin)} className="text-[#B7E5BA] hover:underline transition-colors focus:outline-none focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#B7E5BA]">
                            {isLogin ? 'Register here' : 'Login here'}
                        </button>
                    </p>

                    <button onClick={() => navigate('/')} className="text-xs text-[#A8B8AE] hover:text-[#F1F5F0] transition-colors uppercase tracking-widest flex items-center gap-2 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#5CA87C]">
                        <ArrowLeft className="w-3 h-3" /> BACK TO HOME
                    </button>
                </div>
            </div>
        </div>
    );
}
